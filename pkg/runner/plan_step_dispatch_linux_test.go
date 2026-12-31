package runner

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/commandgroup"
	"github.com/alpacax/alpamon/v2/internal/planstep"
	"github.com/alpacax/alpamon/v2/internal/pool"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/signing"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type planStepDispatchTestExecutor struct {
	t           *testing.T
	credentials *syscall.SysProcAttr
	starts      atomic.Int32
	started     chan struct{}
	resume      chan struct{}
	execute     func(context.Context, *common.CommandArgs) (int, string, error)
}

func (*planStepDispatchTestExecutor) HasHandler(string) bool { return true }

func (d *planStepDispatchTestExecutor) Execute(ctx context.Context, command string, args *common.CommandArgs) (int, string, error) {
	assert.Equal(d.t, common.ShellCmd.String(), command)
	assert.True(d.t, args.SingleStart)
	assert.Equal(d.t, "/bin/true ignored", args.Command)
	assert.Same(d.t, d.credentials, common.CommandCredentialsFromContext(ctx))
	if d.execute != nil {
		return d.execute(ctx, args)
	}
	guard := common.ProcessStartGuardFromContext(ctx)
	if !assert.NotNil(d.t, guard) {
		return 1, "missing process-start guard", nil
	}
	release, err := guard()
	if err != nil {
		return 1, err.Error(), err
	}
	argv := strings.Fields(args.Command)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if err := cmd.Start(); err != nil {
		release()
		return 1, err.Error(), err
	}
	if observe := common.ProcessObserverFromContext(ctx); observe != nil {
		observe(args.CommandID, cmd.Process.Pid)
	}
	release()
	d.starts.Add(1)
	close(d.started)
	select {
	case <-d.resume:
	case <-ctx.Done():
	}
	if err := cmd.Wait(); err != nil {
		return 1, err.Error(), err
	}
	return 0, "started", nil
}

// CheckPlanStepExpiryDuringProcessSetup exercises the finish report using the supplied executor.
func CheckPlanStepExpiryDuringProcessSetup(t *testing.T, execute func(context.Context, *common.CommandArgs, func(int)) (int, string, error)) {
	t.Helper()
	previousPrivileges := planStepCanSetIdentity
	previousQueue := scheduler.Rqueue
	previousSettings := config.GlobalSettings
	t.Cleanup(func() {
		planStepCanSetIdentity = previousPrivileges
		scheduler.Rqueue = previousQueue
		config.GlobalSettings = previousSettings
	})
	planStepCanSetIdentity = func() bool { return true }
	config.GlobalSettings.HTTPThreads = 1

	for _, name := range []string{"without cgroup", "with cgroup"} {
		t.Run(name, func(t *testing.T) {
			store, db := readyPlanStepStore(t, filepath.Join(t.TempDir(), "nonces.sqlite3"), 0)
			acks := make(chan struct{}, 1)
			results := make(chan protocol.CommandResponse, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/events/commands/c1/ack/":
					acks <- struct{}{}
				case "/api/events/commands/c1/fin/":
					var result protocol.CommandResponse
					assert.NoError(t, json.NewDecoder(r.Body).Decode(&result))
					results <- result
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(server.Close)
			api := &scheduler.Session{BaseURL: server.URL, Client: server.Client()}
			cm := agent.NewContextManager()
			reporters := scheduler.StartReporters(api, cm)
			t.Cleanup(func() {
				cm.Shutdown()
				assert.NoError(t, reporters.Shutdown(5*time.Second))
			})

			credentials := &syscall.SysProcAttr{}
			dispatcher := &planStepDispatchTestExecutor{t: t, credentials: credentials}
			dispatcher.execute = func(ctx context.Context, args *common.CommandArgs) (int, string, error) {
				return execute(ctx, args, func(int) { dispatcher.starts.Add(1) })
			}
			var groupDir *os.File
			if name == "with cgroup" {
				var err error
				groupDir, err = os.Open(t.TempDir())
				require.NoError(t, err)
				t.Cleanup(func() { assert.NoError(t, groupDir.Close()) })
			}
			now := time.Now()
			expiry := time.Unix(now.Unix()+4, 0)
			var prepared, startLockReleased bool
			ctx := commandgroup.WithPreparation(t.Context(), func(ctx context.Context) context.Context {
				prepared = true
				assert.True(t, time.Now().Before(expiry))
				if groupDir != nil {
					credentials.UseCgroupFD = true
					credentials.CgroupFD = int(groupDir.Fd())
				}
				timer := time.NewTimer(time.Until(expiry))
				defer timer.Stop()
				<-timer.C
				return ctx
			})
			ctx = commandgroup.WithStartHook(ctx, func(string) func() {
				assert.True(t, prepared)
				return func() { startLockReleased = true }
			})

			ws := attribution(7)
			ws.ExpiresAt = now.Add(time.Minute)
			command := protocol.Command{
				ID: "c1", Shell: "system", Line: "/bin/true ignored",
				WorkSessionID: ws.ID, WorkSessionRevision: protocol.Uint64String(ws.Revision),
				WorkSessionExpiresAt: ws.ExpiresAt.UTC().Format(time.RFC3339),
			}
			cr := NewCommandRunner(&WebsocketClient{ctxManager: cm}, api, command, protocol.CommandData{}, dispatcher)
			cr.workSessions = newWorkSessionRegistry(nil, nil)
			tracked := cr.workSessions.session(ws.ID)
			tracked.known, tracked.revision, tracked.expiresAt = true, ws.Revision, ws.ExpiresAt
			cr.planStep = &planStepAdmission{
				store: store,
				claim: planstep.Claim{Enrollment: "e1", Nonce: make([]byte, 16), CommandID: command.ID,
					IssuedAt: now.Unix(), ExpiresAt: expiry.Unix(), SessionExpiresAt: ws.ExpiresAt.Unix()},
				resolveIdentity: func(string, string) (*syscall.SysProcAttr, error) { return credentials, nil },
			}
			require.NoError(t, cr.Run(ctx))
			assert.Len(t, acks, 1)
			assert.True(t, prepared)
			assert.True(t, startLockReleased)
			assert.Zero(t, dispatcher.starts.Load())
			select {
			case result := <-results:
				assert.False(t, result.Success)
				assert.Equal(t, planstep.ErrExpired.Error(), result.Result)
			case <-time.After(time.Second):
				t.Fatal("missing command finish report")
			}
			var exitCode sql.NullInt64
			require.NoError(t, db.QueryRow("SELECT exit_code FROM consumed").Scan(&exitCode))
			assert.False(t, exitCode.Valid)
		})
	}
}

func TestHandlePlanStepDispatchAndPreConsumptionRefusals(t *testing.T) {
	oldPrivileges := planStepCanSetIdentity
	t.Cleanup(func() { planStepCanSetIdentity = oldPrivileges })
	planStepCanSetIdentity = func() bool { return true }
	for _, tc := range []struct {
		name            string
		state           string
		file            bool
		queueFull       bool
		outage          string
		reject          string
		fileUnavailable bool
		legacy          bool
		cancelIdentity  bool
		ackFailure      bool
		exitStore       string
		refusal         string
	}{
		{name: "cancelled during identity lookup", state: workSessionActive, cancelIdentity: true, refusal: "cancel"},
		{name: "unavailable store", outage: "open", state: workSessionActive, refusal: "cancel"},
		{name: "locked store", outage: "lock", state: workSessionActive, refusal: "cancel"},
		{name: "full queue unavailable store", outage: "open", queueFull: true, state: workSessionActive, refusal: "cancel"},
		{name: "full queue locked store", outage: "lock", queueFull: true, state: workSessionActive, refusal: "cancel"},
		{name: "queue at capacity", state: workSessionActive, queueFull: true, refusal: "queue is full"},
		{name: "identity support", state: workSessionActive, reject: "plan_step execution identity unavailable"},
		{name: "file support", state: workSessionActive, file: true, fileUnavailable: true, reject: "file_exec unavailable"},
		{name: "legacy command envelope", state: workSessionActive, legacy: true},
		{name: "dispatched", state: workSessionActive},
		{name: "store replaced during step", state: workSessionActive, exitStore: "replaced"},
		{name: "exit write lock", state: workSessionActive, exitStore: "locked"},
		{name: "paused Work Session", state: workSessionPaused, refusal: errWorkSessionPaused.Error()},
		{name: "ACK rejected", state: workSessionActive, ackFailure: true, refusal: "acknowledgement failed"},
		{name: "missing verified file", state: workSessionActive, file: true, refusal: FileOpenFailedCode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "nonces.sqlite3")
			store, db := readyPlanStepStore(t, path, 90*24*time.Hour)

			previousStore := localPlanStepStore
			localPlanStepStore = func() *planstep.Store { return store }
			t.Cleanup(func() { localPlanStepStore = previousStore })
			previousSettings := config.GlobalSettings
			config.GlobalSettings = config.Settings{HTTPThreads: 1}
			t.Cleanup(func() { config.GlobalSettings = previousSettings })

			var acks atomic.Int32
			results := make(chan protocol.CommandResponse, 4)
			conflicts := make(chan string, 1)
			rejected := make(chan string, 1)
			reportsDrained := make(chan struct{}, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/events/commands/c1/ack/":
					acks.Add(1)
					var report map[string]string
					assert.NoError(t, json.NewDecoder(r.Body).Decode(&report))
					assert.Equal(t, map[string]string{"verification_outcome": "verified"}, report)
					var consumed int
					assert.NoError(t, db.QueryRowContext(r.Context(), "SELECT count(*) FROM consumed").Scan(&consumed))
					assert.Equal(t, 1, consumed)
					if tc.ackFailure {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
				case "/api/events/commands/c1/fin/":
					var result protocol.CommandResponse
					assert.NoError(t, json.NewDecoder(r.Body).Decode(&result))
					results <- result
				case "/api/events/commands/c1/reject/":
					var reason map[string]string
					assert.NoError(t, json.NewDecoder(r.Body).Decode(&reason))
					assert.NotContains(t, reason, "verification_outcome")
					rejected <- reason["reason"]
				case "/api/events/commands/c2/reject/":
					var result map[string]string
					assert.NoError(t, json.NewDecoder(r.Body).Decode(&result))
					assert.NotContains(t, result, "verification_outcome")
					conflicts <- result["reason"]
				case "/test/report-barrier/":
					reportsDrained <- struct{}{}
				case "/api/events/events/":
					// The reporter also announces its startup.
				default:
					t.Errorf("unexpected request path %s", r.URL.Path)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(server.Close)
			public, private, err := ed25519.GenerateKey(nil)
			require.NoError(t, err)
			keyServer := newTestKeyServer(t, public, "k1")
			t.Cleanup(keyServer.Close)

			session := &scheduler.Session{BaseURL: server.URL, Client: server.Client()}
			cm := agent.NewContextManager()
			previousQueue := scheduler.Rqueue
			t.Cleanup(func() { scheduler.Rqueue = previousQueue })
			reporters := scheduler.StartReporters(session, cm)
			workers := pool.NewPool(1, 1)
			t.Cleanup(func() {
				cm.Shutdown()
				assert.NoError(t, workers.Shutdown(5*time.Second))
				assert.NoError(t, reporters.Shutdown(5*time.Second))
			})

			credentials := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 12345, Gid: 12346}}
			dispatcher := &planStepDispatchTestExecutor{t: t, credentials: credentials, started: make(chan struct{}), resume: make(chan struct{})}
			registry := newWorkSessionRegistry(func(context.Context, string) (WorkSessionSnapshot, error) {
				return WorkSessionSnapshot{State: tc.state, Revision: 7, ExpiresAt: time.Now().Add(5 * time.Minute)}, nil
			}, nil)
			now := time.Now().Unix()
			grant := planStepDispatchGrant(now)
			tracked := registry.session(grant.WorkSessionID)
			tracked.known, tracked.state, tracked.revision = true, tc.state, 7
			identityEntered := make(chan struct{}, 1)
			identityReady := make(chan struct{})
			wc := &WebsocketClient{
				serverID: "s1", apiSession: session, ctxManager: cm, pool: workers,
				workSessions: registry, dispatcher: dispatcher,
				keyManager: signing.NewKeyManager(keyServer.URL, 3600, "", keyServer.Client()),
				planStepIdentity: func(username, group string) (*syscall.SysProcAttr, error) {
					if tc.cancelIdentity {
						identityEntered <- struct{}{}
						<-identityReady
					}
					assert.Equal(t, "operator", username)
					assert.Equal(t, "ops", group)
					return credentials, nil
				},
			}

			if tc.file {
				grant.Shell = "file"
				data, err := json.Marshal(struct {
					Args        []string `json:"args"`
					Interpreter string   `json:"interpreter"`
					Path        string   `json:"path"`
					SHA256      string   `json:"sha256"`
				}{Args: []string{}, Interpreter: "/bin/sh", Path: filepath.Join(t.TempDir(), "missing"), SHA256: "sha256:" + strings.Repeat("a", 64)})
				require.NoError(t, err)
				grant.Data = string(data)
			}
			payload := signedPlanStepPayload(t, grant, private)
			if tc.legacy {
				for _, raw := range []string{
					`{"query":"command","grant":"x"}`,
					`{"query":"command","command":{"shell":"internal","nonce":"x"}}`,
					`{"query":"command","command":{"id":"c1","shell":"internal","line":"help","nonce":"x"}}`,
				} {
					require.Equal(t, outcomeContinue, wc.commandRequestHandler([]byte(raw)))
				}
				require.NoError(t, workers.Submit(ctx, func() error { scheduler.Rqueue.Post("/test/report-barrier/", nil, 99, time.Time{}); return nil }))
				select {
				case <-reportsDrained:
				case <-time.After(5 * time.Second):
					t.Fatal("missing report barrier")
				}
				assert.Zero(t, acks.Load())
				assert.Empty(t, results)
				require.Len(t, rejected, 1)
				assert.Equal(t, "plan_step operands on command envelope", <-rejected)
				var consumed int
				require.NoError(t, db.QueryRow("SELECT count(*) FROM consumed").Scan(&consumed))
				assert.Zero(t, consumed)
				assert.Zero(t, dispatcher.starts.Load())
				return
			}
			var releaseQueue func()
			drained := make(chan struct{})
			if tc.queueFull {
				entered, release := make(chan struct{}), make(chan struct{})
				releaseQueue = sync.OnceFunc(func() { close(release) })
				defer releaseQueue()
				require.NoError(t, workers.Submit(ctx, func() error { close(entered); <-release; return nil }))
				<-entered
				require.NoError(t, workers.Submit(ctx, func() error { close(drained); return nil }))
			}
			if tc.outage != "" {
				var unavailable atomic.Bool
				unavailable.Store(true)
				entered, resume := make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(resume) })
				defer unblock()
				localPlanStepStore = func() *planstep.Store {
					if unavailable.Load() {
						close(entered)
						<-resume
						if tc.outage == "open" {
							return nil
						}
					}
					return store
				}
				var held *sql.Conn
				if tc.outage == "lock" {
					var err error
					held, err = db.Conn(ctx)
					require.NoError(t, err)
				}
				handled := make(chan struct{})
				url := newKeepaliveServer(t, func(_ int, conn *websocket.Conn) {
					if err := conn.WriteMessage(websocket.TextMessage, payload); err != nil {
						return
					}
					if err := conn.WriteMessage(websocket.TextMessage, []byte("barrier")); err != nil {
						return
					}
					_ = readUntilError(conn)
				})
				useWSPath(t, url)
				transport := &WebsocketClient{connectBackoff: newAuthBackoff(minConnectInterval, maxConnectInterval)}
				stop := startReadLoop(t, transport, func(ctx context.Context) {
					transport.Serve(ctx, func(frame []byte) bool {
						if string(frame) == "barrier" {
							close(handled)
							return false
						}
						return wc.commandRequestHandler(frame) == outcomeReconnect
					})
				})
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("store lookup did not start")
				}
				select {
				case <-handled:
				case <-time.After(5 * time.Second):
					t.Fatal("message handler waited for store lookup")
				}
				stop()
				unblock()
				require.Eventually(t, func() bool {
					wc.cancellations.mu.Lock()
					defer wc.cancellations.mu.Unlock()
					return len(wc.cancellations.active["c1"]) == 0
				}, 5*time.Second, time.Millisecond)
				wc.cancellations.cancel("c1")
				require.True(t, wc.cancellations.wasCancelled("c1"))
				unavailable.Store(false)
				if tc.outage == "lock" {
					require.NoError(t, held.Close())
				}
				if releaseQueue != nil {
					releaseQueue()
					<-drained
				}
			}
			if tc.reject != "" {
				if tc.fileUnavailable {
					nonce, err := base64.RawURLEncoding.DecodeString(grant.Nonce)
					require.NoError(t, err)
					wc.dispatchPlanStep(&grant, 7, nonce, false)
				} else {
					wc.planStepIdentity = nil
					wc.handlePlanStep(payload)
				}
				select {
				case reason := <-rejected:
					assert.Equal(t, tc.reject, reason)
				case <-time.After(5 * time.Second):
					t.Fatal("missing rejection")
				}
				var count int
				require.NoError(t, db.QueryRow("SELECT count(*) FROM consumed WHERE command_id='c1'").Scan(&count))
				assert.Equal(t, 1, count)
				assert.Zero(t, acks.Load())
				assert.Zero(t, dispatcher.starts.Load())
				return
			}
			wc.handlePlanStep(payload)
			if tc.cancelIdentity {
				<-identityEntered
				wc.cancellations.cancel(grant.CommandID)
				close(identityReady)
			}
			var exitLock *sql.Conn
			if tc.refusal == "" {
				select {
				case <-dispatcher.started:
				case <-time.After(5 * time.Second):
					t.Fatal("missing original start")
				}
				// The original worker is occupied. A second worker handles the
				// identical delivery, then signals when its Run has returned.
				replays := pool.NewPool(1, 3)
				defer func() { assert.NoError(t, replays.Shutdown(5*time.Second)) }()
				wc.pool = replays
				wc.handlePlanStep(payload)
				done := make(chan struct{})
				require.NoError(t, replays.Submit(ctx, func() error { close(done); return nil }))
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("duplicate did not finish")
				}
				switch tc.exitStore {
				case "replaced":
					require.NoError(t, os.Rename(path, path+".previous"))
					require.NoError(t, os.WriteFile(path, nil, 0600))
					defer cm.Shutdown()
				case "locked":
					var err error
					exitLock, err = db.Conn(ctx)
					require.NoError(t, err)
					defer func() { _ = exitLock.Close() }()
				}
				close(dispatcher.resume)
			}
			var result protocol.CommandResponse
			select {
			case result = <-results:
			case <-time.After(time.Second):
				t.Fatal("missing command finish report")
			}
			if exitLock != nil {
				time.Sleep(2100 * time.Millisecond)
				require.NoError(t, exitLock.Close())
			}
			if tc.refusal == "" {
				free := make(chan struct{})
				require.NoError(t, workers.Submit(ctx, func() error { close(free); return nil }))
				select {
				case <-free:
				case <-time.After(31 * time.Second):
					t.Fatal("exit write held the command worker")
				}
				if tc.exitStore == "replaced" {
					assert.True(t, result.Success)
					assert.EqualValues(t, 1, dispatcher.starts.Load())
					return
				}
			}
			var consumed int
			require.NoError(t, db.QueryRowContext(ctx, "SELECT count(*) FROM consumed").Scan(&consumed))
			if tc.refusal != "" {
				assert.False(t, result.Success)
				assert.Contains(t, result.Result, tc.refusal)
				assert.Zero(t, dispatcher.starts.Load())
				if tc.ackFailure {
					assert.Equal(t, 1, consumed)
					assert.EqualValues(t, 1, acks.Load())
					var exitCode sql.NullInt64
					require.NoError(t, db.QueryRowContext(ctx, "SELECT exit_code FROM consumed").Scan(&exitCode))
					assert.False(t, exitCode.Valid)
				} else {
					assert.Equal(t, 1, consumed)
					assert.Zero(t, acks.Load())
					if tc.cancelIdentity || tc.outage != "" {
						assert.True(t, result.Cancelled)
					}
					if tc.state == workSessionPaused || tc.cancelIdentity {
						registry.mu.Lock()
						tracked.state = workSessionActive
						registry.mu.Unlock()
						close(dispatcher.resume)
						wc.handlePlanStep(payload)
						require.NoError(t, workers.Submit(ctx, func() error { scheduler.Rqueue.Post("/test/report-barrier/", nil, 99, time.Time{}); return nil }))
						select {
						case <-reportsDrained:
						case <-time.After(5 * time.Second):
							t.Fatal("missing report barrier")
						}
						assert.Empty(t, results)
						assert.Zero(t, dispatcher.starts.Load())
						assert.Zero(t, acks.Load())
					}
				}
				return
			}
			assert.True(t, result.Success)
			assert.Equal(t, "started", result.Result)
			assert.Equal(t, 1, consumed)
			assert.EqualValues(t, 1, acks.Load())
			assert.EqualValues(t, 1, dispatcher.starts.Load())

			t.Run("records the exit code through session expiry", func(t *testing.T) {
				var exitCode sql.NullInt64
				var retainUntil int64
				require.NoError(t, db.QueryRowContext(ctx, "SELECT exit_code, session_expiry FROM consumed").
					Scan(&exitCode, &retainUntil))
				assert.True(t, exitCode.Valid)
				assert.Zero(t, exitCode.Int64)
				assert.Equal(t, grant.WorkSessionExpiresAt, retainUntil)
			})
			t.Run("redelivery results retain command attribution", func(t *testing.T) {
				expired := grant
				expired.IssuedAt = now - 121
				expired.ExpiresAt = now - 1
				wc.handlePlanStep(signedPlanStepPayload(t, expired, private))

				conflict := grant
				conflict.CommandID = "c2"
				wc.handlePlanStep(signedPlanStepPayload(t, conflict, private))

				require.NoError(t, wc.pool.Submit(ctx, func() error {
					scheduler.Rqueue.Post("/test/report-barrier/", nil, 99, time.Time{})
					return nil
				}))
				select {
				case <-reportsDrained:
				case <-time.After(5 * time.Second):
					t.Fatal("missing report barrier")
				}
				assert.Empty(t, results)
				select {
				case rejection := <-conflicts:
					assert.NotEmpty(t, rejection)
				default:
					t.Error("missing nonce conflict rejection")
				}
				assert.EqualValues(t, 1, acks.Load())
				assert.EqualValues(t, 1, dispatcher.starts.Load())
			})
		})
	}
}

// verifiedFileTestExecutor runs the verified copy of a file command.
type verifiedFileTestExecutor struct{}

func (verifiedFileTestExecutor) HasHandler(string) bool { return true }

func (verifiedFileTestExecutor) Execute(ctx context.Context, _ string, args *common.CommandArgs) (int, string, error) {
	cmd := exec.CommandContext(ctx, args.ExecArgs[0], args.ExecArgs[1:]...)
	cmd.ExtraFiles = []*os.File{args.VerifiedFile}
	output, err := cmd.CombinedOutput()
	return cmd.ProcessState.ExitCode(), string(output), err
}

// A file that changed after its grant was signed uses the grant up, so putting
// the signed bytes back does not let the same grant run them.
func TestPlanStepChangedFileUsesUpTheGrant(t *testing.T) {
	previousPrivileges, previousStore := planStepCanSetIdentity, localPlanStepStore
	previousSettings, previousQueue := config.GlobalSettings, scheduler.Rqueue
	t.Cleanup(func() {
		planStepCanSetIdentity, localPlanStepStore = previousPrivileges, previousStore
		config.GlobalSettings, scheduler.Rqueue = previousSettings, previousQueue
	})
	store, db := readyPlanStepStore(t, filepath.Join(t.TempDir(), "nonces.sqlite3"), 90*24*time.Hour)
	planStepCanSetIdentity = func() bool { return true }
	localPlanStepStore = func() *planstep.Store { return store }
	config.GlobalSettings = config.Settings{HTTPThreads: 1}

	type report struct {
		path   string
		result protocol.CommandResponse
	}
	reports := make(chan report, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The reporter also announces its startup.
		if r.URL.Path != "/api/events/events/" {
			got := report{path: r.URL.Path}
			if strings.HasSuffix(got.path, "/fin/") {
				assert.NoError(t, json.NewDecoder(r.Body).Decode(&got.result))
			}
			reports <- got
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	nextReport := func(path string) protocol.CommandResponse {
		t.Helper()
		select {
		case got := <-reports:
			require.Equal(t, path, got.path)
			return got.result
		case <-time.After(5 * time.Second):
			t.Fatalf("missing report %s", path)
			return protocol.CommandResponse{}
		}
	}

	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	keyServer := newTestKeyServer(t, public, "k1")
	t.Cleanup(keyServer.Close)
	session := &scheduler.Session{BaseURL: server.URL, Client: server.Client()}
	cm := agent.NewContextManager()
	reporters := scheduler.StartReporters(session, cm)
	workers := pool.NewPool(1, 1)
	t.Cleanup(func() {
		cm.Shutdown()
		assert.NoError(t, workers.Shutdown(5*time.Second))
		assert.NoError(t, reporters.Shutdown(5*time.Second))
	})
	wc := &WebsocketClient{
		serverID: "s1", apiSession: session, ctxManager: cm, pool: workers,
		dispatcher: verifiedFileTestExecutor{},
		keyManager: signing.NewKeyManager(keyServer.URL, 3600, "", keyServer.Client()),
		workSessions: newWorkSessionRegistry(func(context.Context, string) (WorkSessionSnapshot, error) {
			return WorkSessionSnapshot{State: workSessionActive, Revision: 7, ExpiresAt: time.Now().Add(5 * time.Minute)}, nil
		}, nil),
		planStepIdentity: func(string, string) (*syscall.SysProcAttr, error) { return &syscall.SysProcAttr{}, nil },
	}

	signed, changed := []byte("echo signed >> \"$1\"\n"), []byte("echo changed >> \"$1\"\n")
	script, ran := writeScript(t, signed), filepath.Join(t.TempDir(), "ran")
	data, err := json.Marshal(map[string]any{
		"args": []string{ran}, "interpreter": "/bin/sh", "path": script, "sha256": digestOf(signed),
	})
	require.NoError(t, err)
	grant := planStepDispatchGrant(time.Now().Unix())
	grant.Shell, grant.Data = "file", string(data)
	payload := signedPlanStepPayload(t, grant, private)
	requireNothingRan := func() {
		t.Helper()
		_, err := os.Stat(ran)
		require.ErrorIs(t, err, os.ErrNotExist)
	}

	require.NoError(t, os.WriteFile(script, changed, 0o700))
	wc.handlePlanStep(payload)
	result := nextReport("/api/events/commands/c1/fin/")
	assert.False(t, result.Success)
	assert.Equal(t, 1, result.ExitCode)
	assert.Contains(t, result.Result, FileHashMismatchCode)
	requireNothingRan()
	var consumed int
	require.NoError(t, db.QueryRow("SELECT count(*) FROM consumed WHERE command_id='c1'").Scan(&consumed))
	assert.Equal(t, 1, consumed)

	// The barrier is the next report, so the second delivery made none.
	require.NoError(t, os.WriteFile(script, signed, 0o700))
	wc.handlePlanStep(payload)
	require.NoError(t, workers.Submit(t.Context(), func() error {
		scheduler.Rqueue.Post("/test/report-barrier/", nil, 99, time.Time{})
		return nil
	}))
	nextReport("/test/report-barrier/")
	requireNothingRan()

	// A new grant for the same file runs, so only the used grant stopped it.
	grant.CommandID = "c2"
	grant.Nonce = base64.RawURLEncoding.EncodeToString([]byte("another nonce 16"))
	wc.handlePlanStep(signedPlanStepPayload(t, grant, private))
	nextReport("/api/events/commands/c2/ack/")
	result = nextReport("/api/events/commands/c2/fin/")
	assert.True(t, result.Success, result.Result)
	written, err := os.ReadFile(ran)
	require.NoError(t, err)
	assert.Equal(t, "signed\n", string(written))
}

func planStepDispatchGrant(now int64) signing.PlanStepGrant {
	return signing.PlanStepGrant{
		Format: signing.PlanStepSignatureV1, CommandID: "c1", EnrollmentID: "e1",
		Env: map[string]string{}, IssuedAt: now, ExpiresAt: now + 120,
		KeyID: "k1", GroupName: "ops", Username: "operator",
		Line: "/bin/true ignored", Shell: "system", ServerID: "s1", SignerEnvironment: "prod",
		Nonce:      base64.RawURLEncoding.EncodeToString(make([]byte, 16)),
		PlanDigest: strings.Repeat("a", 64), WorkSessionID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		WorkSessionRevision: "7", WorkSessionExpiresAt: now + 300,
	}
}

func signedPlanStepPayload(t *testing.T, grant signing.PlanStepGrant, private ed25519.PrivateKey) []byte {
	t.Helper()
	raw, err := json.Marshal(grant)
	require.NoError(t, err)
	payload, err := json.Marshal(map[string]string{
		"query": "plan_step", "key_id": grant.KeyID,
		"grant":     base64.StdEncoding.EncodeToString(raw),
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(private, raw)),
	})
	require.NoError(t, err)
	return payload
}
