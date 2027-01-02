package command

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/logger"
	"github.com/alpacax/alpamon/v2/pkg/pidfile"
	"github.com/alpacax/alpamon/v2/pkg/svcdef"
	"github.com/alpacax/alpamon/v2/pkg/updater"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestServiceLogStartupFailure(t *testing.T) {
	if os.Getenv("ALPAMON_TEST_STARTUP") == "1" {
		runAgent(make(chan struct{}))
		return
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs administrator access")
	}
	for _, tc := range []struct{ name, diagnostic string }{
		{"fatal config", "failed to load config file"},
		{"identity", "Failed to open installation identity store"},
		{"pid", "Failed to create PID file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ProgramData", t.TempDir())
			require.NoError(t, utils.EnsureDirectories())
			conf := "[server]\nurl = http://127.0.0.1\nid = sample\nkey = test-value\n"
			if tc.name == "fatal config" {
				conf = "[server]\nkey test-value\n"
			}
			require.NoError(t, os.WriteFile(filepath.Join(utils.ConfigDir(), "alpamon.conf"), []byte(conf), 0600))
			if tc.name == "identity" {
				require.NoError(t, os.WriteFile(filepath.Join(utils.DataDir(), "identity"), nil, 0600))
			} else if tc.name == "pid" {
				require.NoError(t, os.WriteFile(pidfile.FilePath("alpamon"), []byte(strconv.Itoa(os.Getpid())), 0600))
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServiceLogStartupFailure$")
			cmd.Env = append(os.Environ(), "ALPAMON_TEST_STARTUP=1")
			var exit *exec.ExitError
			require.ErrorAs(t, cmd.Run(), &exit)
			require.Equal(t, 1, exit.ExitCode())
			data, err := os.ReadFile(filepath.Join(utils.LogDir(), "alpamon.log"))
			require.NoError(t, err)
			assert.Contains(t, string(data), tc.diagnostic)
			assert.NotContains(t, string(data), "test-value")
		})
	}
}

// The test executable stands in for the previous version for one SCM start.
// The real updater replaces it with the agent built by the Windows job.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "alpamon.exe" && runningAsWindowsService() {
		if err := svc.Run(svcdef.ServiceName, updateService{}); err != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

type updateService struct{}

func (updateService) Execute(args []string, _ <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	if len(args) != 3 || !strings.HasPrefix(args[1], "http://127.0.0.1:") {
		return false, 1
	}
	status <- svc.Status{State: svc.Running}
	w := utils.NewServiceLog()
	defer func() { _ = w.Close() }()
	logger.InitLogger(w)
	opts := updater.Options{BaseURL: args[1], ChecksumsSHA256: args[2]}
	if err := updater.SelfUpdate(context.Background(), "v1.0.0", opts); err != nil {
		_, _ = fmt.Fprintln(w, err)
		return false, 1
	}
	restartAgent()
	return false, 1
}

func serveUpdate(t *testing.T, binary []byte) (string, string) {
	t.Helper()
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "alpamon.exe", Mode: 0755, Size: int64(len(binary))}))
	_, err := tw.Write(binary)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	const file = "alpamon-1.0.0-windows-amd64.tar.gz"
	checksums := fmt.Sprintf("%x  %s\n", sha256.Sum256(archive.Bytes()), file)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1.0.0/alpamon-1.0.0-checksums.sha256", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, checksums)
	})
	mux.HandleFunc("/v1.0.0/"+file, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(archive.Bytes())
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL, fmt.Sprintf("%x", sha256.Sum256([]byte(checksums)))
}

func TestWindowsServiceLog(t *testing.T) {
	binary := os.Getenv("ALPAMON_SERVICE_TEST_BINARY")
	if binary == "" {
		t.Skip("requires an isolated Windows Server runner")
	}
	require.Equal(t, "github-hosted", os.Getenv("RUNNER_ENVIRONMENT"))
	require.True(t, windows.GetCurrentProcessToken().IsElevated())
	manager, err := mgr.Connect()
	require.NoError(t, err)
	defer func() { assert.NoError(t, manager.Disconnect()) }()
	_, err = manager.OpenService(svcdef.ServiceName)
	require.ErrorIs(t, err, windows.ERROR_SERVICE_DOES_NOT_EXIST)
	install := filepath.Join(os.Getenv("ProgramFiles"), "alpamon")
	for _, path := range []string{install, utils.ConfigDir()} {
		_, err := os.Lstat(path)
		require.ErrorIs(t, err, os.ErrNotExist)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/servers/servers/register/":
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprint(w, `{"id":"sample","key":"example-key","name":"windows"}`)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			_, _ = fmt.Fprint(w, `{"commissioned":true}`)
		}
	}))
	defer server.Close()
	run := func(exe string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput()
		require.NoError(t, err, "%s", out)
		t.Log(string(out))
	}

	path := filepath.Join(utils.LogDir(), "alpamon.log")
	conf := filepath.Join(utils.ConfigDir(), "alpamon.conf")
	exe := filepath.Join(install, "alpamon.exe")
	w := utils.NewServiceLog()
	_, err = w.Write([]byte("before registration\n"))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.NoError(t, os.WriteFile(conf, []byte("[server]\nurl = "+server.URL+"\nid = previous\nkey = previous\n"), 0600))
	run(binary, "register", "--url", server.URL, "--token", "example-token", "--force", "--no-cloud-probe")
	s, err := manager.OpenService(svcdef.ServiceName)
	require.NoError(t, err)
	defer func() {
		if s != nil {
			_, _ = s.Control(svc.Stop)
			_ = s.Delete()
			_ = s.Close()
		}
	}()
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		return data
	}
	wait := func(state svc.State, lines ...string) {
		t.Helper()
		require.Eventually(t, func() bool {
			st, err := s.Query()
			if err != nil || st.State != state {
				return false
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return false
			}
			for _, line := range lines {
				_, next, found := bytes.Cut(data, []byte(line))
				if !found {
					return false
				}
				data = next
			}
			return true
		}, time.Minute, 250*time.Millisecond, "waiting for %v and %q", state, lines)
	}
	const start, ready = "Starting alpamon...", "alpamon initialized and running."
	wait(svc.Running, "before registration", start, ready)
	registration := read(conf)
	_, err = s.Control(svc.Stop)
	require.NoError(t, err)
	wait(svc.Stopped)
	require.NoError(t, s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.NoAction}}, 60))
	require.NoError(t, os.WriteFile(conf, []byte("[server]\nkey malformed-example\n"), 0600))
	require.NoError(t, s.Start())
	wait(svc.Stopped, ready, start, "failed to load config file")
	assert.Contains(t, string(read(path)), "ini.ErrDelimiterNotFound")
	for _, value := range []string{"malformed-example", "example-key", "example-token"} {
		assert.NotContains(t, string(read(path)), value)
	}
	require.NoError(t, os.WriteFile(conf, registration, 0600))
	require.NoError(t, s.SetRecoveryActions(svcdef.DefaultRecoveryActions(), svcdef.RecoveryResetSeconds))
	require.NoError(t, s.Start())
	wait(svc.Running, "failed to load config file", start, ready)
	run("powershell.exe", "-NoProfile", "-NonInteractive", "-File", filepath.Join("..", "..", "..", ".github", "scripts", "test_service_log.ps1"))
	wait(svc.Running, start, ready)
	for _, file := range []string{path, path + ".1"} {
		sd, err := windows.GetNamedSecurityInfo(file, windows.SE_FILE_OBJECT, windows.LABEL_SECURITY_INFORMATION)
		require.NoError(t, err)
		assert.Contains(t, sd.String(), "(ML;;NW;;;HI)")
	}

	_, err = s.Control(svc.Stop)
	require.NoError(t, err)
	wait(svc.Stopped)
	agent := read(binary)
	url, digest := serveUpdate(t, agent)
	require.NoError(t, os.Rename(exe, exe+".previous"))
	require.NoError(t, os.WriteFile(exe, read(os.Args[0]), 0755))
	require.NoError(t, s.Start(url, digest))
	wait(svc.Running, "Self-update completed.", "exiting with status 1", start, ready)
	assert.Equal(t, sha256.Sum256(agent), sha256.Sum256(read(exe)))
	assert.Equal(t, registration, read(conf))
	require.NoError(t, s.Close())
	s = nil
	run(exe, "unregister", "--yes")
	_, err = os.Stat(conf)
	assert.ErrorIs(t, err, os.ErrNotExist)
	require.Eventually(t, func() bool {
		handle, err := manager.OpenService(svcdef.ServiceName)
		if err == nil {
			_ = handle.Close()
		}
		return errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST)
	}, 30*time.Second, 250*time.Millisecond)
}

type pausedServiceWriter struct {
	mu      sync.Mutex
	release chan struct{}
	bytes.Buffer
}

func (w *pausedServiceWriter) Write(p []byte) (int, error) {
	<-w.release
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.Buffer.Write(p)
}

func TestServiceLogStop(t *testing.T) {
	t.Run("stalled", testStalledServiceStop)
	for _, phase := range []string{"opening", "writing"} {
		for _, request := range []string{"stop", "closed"} {
			t.Run(phase+"/"+request, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					old := log.Logger
					defer func() { log.Logger = old }()
					var early bytes.Buffer
					log.Logger = zerolog.New(&early)
					w := &pausedServiceWriter{release: make(chan struct{})}
					canceled := make(chan struct{})
					service := alpamonService(func(ready chan<- struct{}) {
						setShutdownFunc(func() { close(canceled) })
						defer setShutdownFunc(nil)
						close(ready)
						if phase == "opening" {
							<-w.release
						}
						log.Logger = zerolog.New(w)
						log.Info().Msg("starting")
						<-canceled
					})
					requests := make(chan svc.ChangeRequest)
					changes := make(chan svc.Status, 4)
					go service.Execute(nil, requests, changes)
					assert.Equal(t, svc.StartPending, (<-changes).State)
					assert.Equal(t, svc.Running, (<-changes).State)
					synctest.Wait()
					want := "Windows Service received"
					if request == "stop" {
						requests <- svc.ChangeRequest{Cmd: svc.Stop}
					} else {
						want = "Windows Service control channel closed unexpectedly"
						close(requests)
					}
					synctest.Wait()
					select {
					case <-canceled:
					default:
						assert.Fail(t, "shutdown did not start while the log was unavailable")
					}
					select {
					case status := <-changes:
						assert.Equal(t, svc.StopPending, status.State)
					default:
						assert.Fail(t, "missing StopPending while the log was unavailable")
					}
					close(w.release)
					synctest.Wait()
					assert.Empty(t, early.String())
					assert.Equal(t, 1, strings.Count(w.String(), want))
					assert.Equal(t, svc.Stopped, (<-changes).State)
				})
			})
		}
	}
}

func testStalledServiceStop(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	w := utils.NewServiceLog()
	defer func() { assert.NoError(t, w.Close()) }()
	old := log.Logger
	defer func() { log.Logger = old }()
	entered, release := make(chan struct{}), make(chan struct{})
	// Inject a stalled file operation without exposing the writer hook outside tests.
	field := reflect.ValueOf(w).Elem().FieldByName("write")
	reflect.NewAt(field.Type(), field.Addr().UnsafePointer()).Elem().Set(reflect.ValueOf(func(f *os.File, p []byte) (int, error) {
		select {
		case <-entered:
		default:
			close(entered)
		}
		<-release
		return f.Write(p)
	}))
	log.Logger = zerolog.New(w)
	stop := make(chan struct{})
	service := alpamonService(func(ready chan<- struct{}) {
		setShutdownFunc(func() { close(stop) })
		defer setShutdownFunc(nil)
		close(ready)
		<-stop
		for range 20 {
			log.Info().Msg("stopping")
		}
	})
	requests := make(chan svc.ChangeRequest, 1)
	changes := make(chan svc.Status, 4)
	done := make(chan struct{})
	go func() {
		service.Execute(nil, requests, changes)
		close(done)
	}()
	require.Equal(t, svc.StartPending, (<-changes).State)
	require.Equal(t, svc.Running, (<-changes).State)
	first := make(chan struct{})
	go func() {
		log.Info().Msg("starting")
		close(first)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("file writer did not start")
	}
	written, closed := make(chan struct{}), make(chan struct{})
	go func() {
		n, err := w.Write([]byte("later"))
		assert.NoError(t, err)
		assert.Equal(t, 5, n)
		close(written)
	}()
	go func() {
		assert.NoError(t, w.Close())
		close(closed)
	}()
	requests <- svc.ChangeRequest{Cmd: svc.Stop}
	assert.Equal(t, svc.StopPending, (<-changes).State)
	deadline := time.Now().Add(time.Second)
	for name, c := range map[string]chan struct{}{
		"initial write": first, "Write": written, "Close": closed, "service stop": done,
	} {
		select {
		case <-c:
		case <-time.After(time.Until(deadline)):
			assert.Failf(t, "service log timeout", "%s blocked behind the stalled log", name)
		}
	}
	close(release)
	<-first
	<-written
	<-closed
	<-done
	assert.Equal(t, svc.Stopped, (<-changes).State)
}
