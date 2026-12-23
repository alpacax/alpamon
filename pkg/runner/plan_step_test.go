//go:build linux

package runner

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/planstep"
	"github.com/alpacax/alpamon/v2/internal/pool"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/signing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlanStepAdmissionConsumesBeforeACKAndFencesStart(t *testing.T) {
	old := planStepCanSetIdentity
	t.Cleanup(func() { planStepCanSetIdentity = old })
	planStepCanSetIdentity = func() bool { return true }
	for _, tc := range []struct {
		name    string
		status  int
		change  func(*trackedWorkSession, context.CancelFunc)
		refusal error
	}{
		{"start chained command once", http.StatusNoContent, nil, nil},
		{"acknowledgement failure", http.StatusServiceUnavailable, nil, nil},
		{"acknowledgement redirect", http.StatusFound, nil, nil},
		{"session revision change", http.StatusNoContent, func(s *trackedWorkSession, _ context.CancelFunc) { s.revision++ }, errWorkSessionStale},
		{"pause", http.StatusNoContent, func(s *trackedWorkSession, _ context.CancelFunc) { s.state = workSessionPaused }, errWorkSessionPaused},
		{"end", http.StatusNoContent, func(s *trackedWorkSession, _ context.CancelFunc) { s.state = workSessionEnded }, errWorkSessionEnded},
		{"cancellation", http.StatusNoContent, func(_ *trackedWorkSession, cancel context.CancelFunc) { cancel() }, context.Canceled},
		{"session expiry", http.StatusNoContent, func(s *trackedWorkSession, _ context.CancelFunc) { s.expiresAt = time.Now() }, errWorkSessionExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "nonce.sqlite3")
			store, db := readyPlanStepStore(t, path, 0)

			now := time.Now().Unix()
			admission := planStepAdmission{
				store: store,
				claim: planstep.Claim{Enrollment: "e1", Nonce: make([]byte, 16), CommandID: "c1", IssuedAt: now, ExpiresAt: now + 300, SessionExpiresAt: now + 600},
			}
			var acks atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/api/events/commands/c1/ack/", r.URL.Path)
				var count int
				err := db.QueryRowContext(r.Context(), "SELECT count(*) FROM consumed").Scan(&count)
				assert.NoError(t, err)
				assert.Equal(t, 1, count)
				acks.Add(1)
				if tc.status == http.StatusFound {
					w.Header().Set("Location", "/other")
				}
				w.WriteHeader(tc.status)
			}))
			t.Cleanup(server.Close)
			session := &scheduler.Session{BaseURL: server.URL, Client: server.Client()}
			registry := newWorkSessionRegistry(nil, nil)
			ws := protocol.WorkSession{ID: "ws1", Revision: 7, ExpiresAt: time.Now().Add(time.Minute)}
			tracked := registry.session(ws.ID)
			tracked.known, tracked.state, tracked.revision = true, workSessionActive, 7
			binding := workSessionBinding{registry: registry, attribution: ws}
			startCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			startCtx = common.WithProcessStartGuard(startCtx, binding.beginProcessStart)
			ctx = common.WithProcessStartGuard(ctx, binding.beginProcessStart)
			planStepCanSetIdentity = func() bool { return false }
			_, refused := admission.admit(startCtx, session, "c1")
			require.ErrorContains(t, refused, "identity unavailable")
			require.Zero(t, acks.Load())
			var consumed int
			require.NoError(t, db.QueryRow("SELECT count(*) FROM consumed").Scan(&consumed))
			require.Zero(t, consumed)
			planStepCanSetIdentity = func() bool { return true }
			admitted, err := admission.admit(startCtx, session, "c1")
			if tc.status != http.StatusNoContent {
				assert.ErrorContains(t, err, "acknowledgement failed")
			} else {
				require.NoError(t, err)
				if tc.change != nil {
					tc.change(tracked, cancel)
				}
				guard := common.ProcessStartGuardFromContext(admitted)
				release, startErr := guard()
				if tc.refusal != nil {
					assert.ErrorIs(t, startErr, tc.refusal)
				} else {
					require.NoError(t, startErr)
					child := exec.Command("/bin/sh", "-c", "printf first && printf second")
					out, err := child.Output()
					release()
					require.NoError(t, err)
					assert.Equal(t, "firstsecond", string(out))
				}
				_, startErr = guard()
				assert.ErrorIs(t, startErr, planstep.ErrConsumed)
			}
			retry := admission
			retry.claim.CommandID = "c2"
			if tc.change == nil && tc.status == http.StatusNoContent {
				grant := verifyRotatedPlanGrant(t, now)
				nonce, err := base64.RawURLEncoding.DecodeString(grant.Nonce)
				require.NoError(t, err)
				retry.claim = planstep.Claim{Enrollment: grant.EnrollmentID, Nonce: nonce, CommandID: grant.CommandID,
					IssuedAt: grant.IssuedAt, ExpiresAt: grant.ExpiresAt, SessionExpiresAt: grant.WorkSessionExpiresAt}
			}
			_, err = retry.admit(ctx, session, "c2")
			assert.ErrorIs(t, err, planstep.ErrNonceConflict)
			assert.EqualValues(t, 1, acks.Load())
		})
	}
}

// A plan step can come with a new nonce for a command that was accepted before.
func TestAPlanStepAsksTheJournalBeforeAnyAnswer(t *testing.T) {
	previousStore, previousPrivileges := localPlanStepStore, planStepCanSetIdentity
	t.Cleanup(func() { localPlanStepStore, planStepCanSetIdentity = previousStore, previousPrivileges })
	planStepCanSetIdentity = func() bool { return true }
	const base = "/api/events/commands/c1/"
	for name, tc := range map[string]struct {
		shell   string
		state   string
		journal string
		sent    []string
	}{
		"new":                          {"system", workSessionActive, "", []string{base + "ack/", base + "fin/"}},
		"repeated":                     {"system", workSessionActive, "has it", nil},
		"cannot be recorded":           {"system", workSessionActive, "broken", []string{base + "fin/"}},
		"cannot be looked up":          {"system", workSessionActive, "blind", nil},
		"no journal":                   {"system", workSessionActive, "missing", []string{base + "fin/"}},
		"new, paused session":          {"system", workSessionPaused, "", []string{base + "fin/"}},
		"repeated, paused session":     {"system", workSessionPaused, "has it", nil},
		"new, without file steps":      {"file", workSessionActive, "", []string{base + "reject/"}},
		"repeated, without file steps": {"file", workSessionActive, "has it", nil},
	} {
		t.Run(name, func(t *testing.T) {
			store, db := readyPlanStepStore(t, filepath.Join(t.TempDir(), "nonce.sqlite3"), 0)
			localPlanStepStore = func() *planstep.Store { return store }
			journal := &memJournal{broken: tc.journal == "broken", blind: tc.journal == "blind", missing: tc.journal == "missing"}
			if tc.journal == "has it" {
				_, err := journal.AcceptCommand("c1", connectionB)
				require.NoError(t, err)
			}
			dispatcher := &cancelTestDispatcher{}
			client := newBoundClient(t, admitted(useLease(t, true), connectionA, "1"), journal, dispatcher)
			client.apiSession = scheduler.InitSession()
			client.planStepIdentity = func(string, string) (*syscall.SysProcAttr, error) { return &syscall.SysProcAttr{}, nil }
			tracked := client.workSessions.session(wsID)
			tracked.known, tracked.state, tracked.revision = true, tc.state, 7
			now := time.Now().Unix()
			grant := signing.PlanStepGrant{
				CommandID: "c1", EnrollmentID: "e1", Shell: tc.shell, Line: "ignored", IssuedAt: now, ExpiresAt: now + 300,
				WorkSessionID: wsID, WorkSessionExpiresAt: now + 600,
			}
			client.dispatchPlanStep(&grant, 7, make([]byte, 16), false)
			require.Eventually(t, func() bool {
				var consumed int
				err := db.QueryRow("SELECT count(*) FROM consumed WHERE command_id='c1'").Scan(&consumed)
				client.mu.Lock()
				defer client.mu.Unlock()
				return err == nil && consumed == 1 && len(client.paths) >= len(tc.sent)
			}, 5*time.Second, time.Millisecond, "the nonce is used up in any case")
			assert.ElementsMatch(t, tc.sent, client.sent())
			assert.Equal(t, name == "new", dispatcher.calls.Load() == 1)

			grant.CommandID = "c2"
			client.dispatchPlanStep(&grant, 7, make([]byte, 16), true)
			require.Eventually(t, func() bool {
				client.mu.Lock()
				defer client.mu.Unlock()
				return len(client.paths) > len(tc.sent)
			}, 5*time.Second, time.Millisecond)
			assert.Contains(t, client.sent(), "/api/events/commands/c2/reject/", "its nonce belongs to the first command")
			assert.False(t, journal.has("c2"))
		})
	}
}

func verifyRotatedPlanGrant(t *testing.T, now int64) *signing.PlanStepGrant {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	grant := signing.PlanStepGrant{
		AllowSh: true, CommandID: "c2", EnrollmentID: "e1", Env: map[string]string{},
		Format: signing.PlanStepSignatureV1, GroupName: "ops", IssuedAt: now,
		ExpiresAt: now + 300, KeyID: "k2", Line: "printf first && printf second",
		Nonce:      base64.RawURLEncoding.EncodeToString(make([]byte, 16)),
		PlanDigest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ServerID:   "s1", Shell: "system", SignerEnvironment: "prod", Username: "operator",
		WorkSessionExpiresAt: now + 600, WorkSessionID: "ws1", WorkSessionRevision: "7",
	}
	var encoded strings.Builder
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	require.NoError(t, encoder.Encode(grant))
	raw := []byte(strings.TrimSuffix(encoded.String(), "\n"))
	payload, err := json.Marshal(map[string]string{
		"query": "plan_step", "key_id": grant.KeyID,
		"grant":     base64.StdEncoding.EncodeToString(raw),
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(private, raw)),
	})
	require.NoError(t, err)
	verified, err := signing.VerifyPlanStep(payload, "s1", "prod", func(kid string) (ed25519.PublicKey, error) {
		assert.Equal(t, "k2", kid)
		return public, nil
	})
	require.NoError(t, err)
	return verified
}

func TestPlanStepVerificationIsMandatoryInBothModes(t *testing.T) {
	previousStore, previousPrivileges := localPlanStepStore, planStepCanSetIdentity
	previousSettings, previousQueue := config.GlobalSettings, scheduler.Rqueue
	t.Cleanup(func() {
		localPlanStepStore, planStepCanSetIdentity = previousStore, previousPrivileges
		config.GlobalSettings, scheduler.Rqueue = previousSettings, previousQueue
	})
	planStepCanSetIdentity = func() bool { return true }
	config.GlobalSettings = config.Settings{HTTPThreads: 1}

	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	otherPublic, otherPrivate, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	require.NotEqual(t, public, otherPublic)
	server := newTestKeyServer(t, public, "k1")
	t.Cleanup(server.Close)

	legacy := &protocol.Command{ID: "c1", Shell: "system", Line: "uptime"}
	signCommand(t, legacy, "s1", private)
	for _, mode := range []string{"monitor", "enforce"} {
		t.Run(mode, func(t *testing.T) {
			grant := planStepDispatchGrant(time.Now().Unix())
			store, _ := readyPlanStepStore(t, filepath.Join(t.TempDir(), "nonce.sqlite3"), 0)
			var storeCalls, acks, finishes atomic.Int32
			localPlanStepStore = func() *planstep.Store {
				storeCalls.Add(1)
				return store
			}
			drained := make(chan struct{}, 1)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/events/commands/c1/ack/":
					acks.Add(1)
				case "/api/events/commands/c1/fin/":
					finishes.Add(1)
				case "/test/report-barrier/":
					drained <- struct{}{}
				case "/api/events/events/":
				default:
					assert.Fail(t, "unexpected report", "%s", r.URL.Path)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(api.Close)
			session := &scheduler.Session{BaseURL: api.URL, Client: api.Client()}
			cm := agent.NewContextManager()
			reporters := scheduler.StartReporters(session, cm)
			workers := pool.NewPool(1, 2)
			t.Cleanup(func() {
				cm.Shutdown()
				assert.NoError(t, workers.Shutdown(5*time.Second))
				assert.NoError(t, reporters.Shutdown(5*time.Second))
			})
			registry := newWorkSessionRegistry(nil, nil)
			tracked := registry.session(grant.WorkSessionID)
			tracked.known, tracked.state, tracked.revision = true, workSessionActive, 7
			wc := &WebsocketClient{
				serverID: grant.ServerID, signingMode: mode,
				keyManager: signing.NewKeyManager(server.URL, 3600, "", server.Client()),
				apiSession: session, ctxManager: cm, pool: workers,
				dispatcher: &fakeDispatcher{}, workSessions: registry,
				planStepIdentity: func(string, string) (*syscall.SysProcAttr, error) {
					return &syscall.SysProcAttr{}, nil
				},
			}
			deliver := func(t *testing.T, raw []byte) {
				t.Helper()
				require.Equal(t, outcomeContinue, wc.commandRequestHandler(raw))
				// Drain the single worker and reporter before asserting that nothing was sent.
				require.NoError(t, workers.Submit(t.Context(), func() error {
					scheduler.Rqueue.Post("/test/report-barrier/", nil, 99, time.Time{})
					return nil
				}))
				select {
				case <-drained:
				case <-time.After(5 * time.Second):
					t.Fatal("missing report barrier")
				}
			}

			rawGrant, err := json.Marshal(grant)
			require.NoError(t, err)
			for _, tc := range []struct{ name, signature string }{
				{"unsigned", ""},
				{"legacy signature from the active key", legacy.Signature},
				{"signature from the wrong key", base64.StdEncoding.EncodeToString(ed25519.Sign(otherPrivate, rawGrant))},
			} {
				t.Run(tc.name, func(t *testing.T) {
					raw, err := json.Marshal(map[string]string{
						"query": "plan_step", "key_id": grant.KeyID,
						"grant": base64.StdEncoding.EncodeToString(rawGrant), "signature": tc.signature,
					})
					require.NoError(t, err)
					deliver(t, raw)
					assert.Zero(t, storeCalls.Load())
					assert.Zero(t, acks.Load())
					assert.Zero(t, finishes.Load())
				})
			}
			deliver(t, signedPlanStepPayload(t, grant, private))
			assert.EqualValues(t, 1, storeCalls.Load())
			assert.EqualValues(t, 1, acks.Load())
			assert.EqualValues(t, 1, finishes.Load())
		})
	}
}

func TestCommandEnvelopeRejectsPlanStepOperands(t *testing.T) {
	for _, raw := range []string{
		`{"query":"command","command":{"shell":"internal"},"grant":"x"}`,
		`{"query":"command","command":{"shell":"internal","nonce":"x"}}`,
	} {
		assert.True(t, hasPlanStepFields([]byte(raw)))
	}
	assert.False(t, hasPlanStepFields([]byte(`{"query":"command","command":{"shell":"file","key_id":"k1","signature":"x"}}`)))
}
