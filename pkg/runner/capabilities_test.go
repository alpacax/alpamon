package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
)

type filesHostTransport func(*http.Request) (*http.Response, error)

func (f filesHostTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func filesHostStub(t *testing.T, handler http.HandlerFunc) *http.Client {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	tr := server.Client().Transport.(*http.Transport)
	tr.TLSClientConfig.ServerName = "127.0.0.1"
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	previous := newFilesHostClient
	newFilesHostClient = func() *http.Client { return &http.Client{Transport: tr} }
	t.Cleanup(func() { newFilesHostClient = previous })
	return server.Client()
}

func TestFilesHostReachable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"exact", 200, "ok", true},
		{"other success status", 201, "ok", false},
		{"redirect", 302, "ok", false},
		{"error", 503, "ok", false},
		{"empty", 200, "", false},
		{"different case", 200, "OK", false},
		{"trailing newline", 200, "ok\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			filesHostStub(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assert.Equal(t, "files.us1.alpacon.io", r.Host)
				assert.Equal(t, "/healthz", r.RequestURI)
				assert.Empty(t, r.Header.Get("Authorization"))
				w.Header().Set("Location", "/elsewhere")
				w.WriteHeader(tc.status)
				_, err := io.WriteString(w, tc.body)
				assert.NoError(t, err)
			})
			assert.Equal(t, tc.want, filesHostReachable(t.Context(), "https://user@ws.us1.alpacon.io:8443/api/?q=1"))
			assert.Equal(t, int32(1), calls.Load())
		})
	}
}

func TestFilesHostWithoutDNSRoot(t *testing.T) {
	filesHostStub(t, func(_ http.ResponseWriter, r *http.Request) {
		assert.Fail(t, "unexpected probe", "host %s", r.Host)
	})
	for _, server := range []string{
		"", "://bad", "https://localhost", "https://127.0.0.1:8443", "https://[::1]", "https://ws..test",
		"https://ws.com", "https://ws.co.uk", "https://ws.co.uk.",
		"https://ws.compute.amazonaws.com",
	} {
		assert.False(t, filesHostReachable(t.Context(), server), server)
	}
}

type filesHostLogBuffer struct {
	bytes.Buffer
	t *testing.T
}

func (b *filesHostLogBuffer) Write(p []byte) (int, error) {
	if assert.True(b.t, lastFilesHostProbe.TryLock(), "debug write holds the probe mutex") {
		lastFilesHostProbe.Unlock()
	}
	return b.Buffer.Write(p)
}

func TestFilesHostReachabilityLog(t *testing.T) {
	output := filesHostLogBuffer{t: t}
	previous, level := log.Logger, zerolog.GlobalLevel()
	log.Logger = zerolog.New(&output)
	zerolog.SetGlobalLevel(zerolog.DebugLevel)
	t.Cleanup(func() {
		log.Logger = previous
		zerolog.SetGlobalLevel(level)
	})

	var calls atomic.Int32
	filesHostStub(t, func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1, 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 3:
			_, err := io.WriteString(w, "unexpected response")
			assert.NoError(t, err)
		default:
			_, err := io.WriteString(w, "ok")
			assert.NoError(t, err)
		}
	})
	for i := range 5 {
		assert.Equal(t, i >= 3, filesHostReachable(t.Context(), "https://ws.logs.test/?q=private"))
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	require.Len(t, lines, 2)
	assert.Contains(t, lines[0], `"level":"debug"`)
	assert.Contains(t, lines[0], `"host":"files.logs.test"`)
	assert.Contains(t, lines[0], `"error_class":"http_status"`)
	assert.Contains(t, lines[0], `"reachable":false`)
	assert.Contains(t, lines[1], `"reachable":true`)
	assert.NotContains(t, output.String(), "private")
	assert.NotContains(t, output.String(), "unexpected response")
}

func TestFilesHostStartupAndTimeout(t *testing.T) {
	previous := newFilesHostClient
	t.Cleanup(func() { newFilesHostClient = previous })
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		var startupErr error
		newFilesHostClient = func() *http.Client {
			return &http.Client{Transport: filesHostTransport(func(r *http.Request) (*http.Response, error) {
				first := calls.Add(1) == 1
				<-r.Context().Done()
				if first {
					startupErr = r.Context().Err()
				}
				return nil, r.Context().Err()
			})}
		}
		session := &scheduler.Session{BaseURL: "https://ws.example.test"}
		manager := agent.NewContextManager()
		CommitAsync(session, true, manager)
		synctest.Wait()
		assert.Equal(t, int32(1), calls.Load())
		manager.Shutdown()
		synctest.Wait()
		assert.ErrorIs(t, startupErr, context.Canceled)
		start := time.Now()
		assert.Equal(t, agentCapabilities(), reportCapabilities(t.Context(), session.BaseURL, agentCapabilities()))
		assert.Equal(t, 5*time.Second, time.Since(start))
		assert.Equal(t, int32(2), calls.Load())
	})
}

func TestFilesHostReportAttempts(t *testing.T) {
	type report struct {
		method, path string
		capabilities []string
	}
	reports := make(chan report, 4)
	var probes, commits atomic.Int32
	client := filesHostStub(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "files.example.test", r.Host)
			assert.Empty(t, r.Header.Get("Authorization"))
			assert.Empty(t, r.Header.Get("Cookie"))
			if probes.Add(1) == 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, err := io.WriteString(w, "ok")
			assert.NoError(t, err)
			return
		}
		assert.Equal(t, "workspace.example.test:8443", r.Host)
		assert.Equal(t, "test-agent", r.Header.Get("Authorization"))
		if r.URL.Path == eventURL {
			return
		}
		var body struct {
			Capabilities []string `json:"capabilities"`
		}
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		reports <- report{r.Method, r.URL.Path, body.Capabilities}
		if r.Method == http.MethodPut && commits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	session := &scheduler.Session{BaseURL: "https://workspace.example.test:8443", Client: client, Authorization: "test-agent"}
	threads, queue := config.GlobalSettings.HTTPThreads, scheduler.Rqueue
	config.GlobalSettings.HTTPThreads = 1
	t.Cleanup(func() { config.GlobalSettings.HTTPThreads, scheduler.Rqueue = threads, queue })
	reporters := scheduler.StartReporters(session, agent.NewContextManager())
	t.Cleanup(func() { assert.NoError(t, reporters.Shutdown(5*time.Second)) })

	check := func(want report) {
		t.Helper()
		select {
		case got := <-reports:
			assert.Equal(t, want, got)
		case <-time.After(5 * time.Second):
			t.Fatal("report did not arrive")
		}
	}
	base := agentCapabilities()
	reachable := append(agentCapabilities(), "files_host_reachable")
	commitAndNotify(&commitData{Capabilities: base})
	check(report{http.MethodPut, "/api/servers/servers/-/commit/", reachable})
	check(report{http.MethodPut, "/api/servers/servers/-/commit/", base})
	syncServerData(session)
	check(report{http.MethodPatch, "/api/servers/servers/-/sync/", reachable})
	require.Equal(t, int32(3), probes.Load())
}

func TestAgentCapabilitiesNameInstallFileWhereItRuns(t *testing.T) {
	old := installFileAvailable
	t.Cleanup(func() { installFileAvailable = old })
	for _, available := range []bool{true, false} {
		installFileAvailable = func() bool { return available }
		assert.Equal(t, available, slices.Contains(agentCapabilities(), "install_file"))
	}
}
