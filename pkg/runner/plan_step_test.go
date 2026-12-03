//go:build linux

package runner

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/planstep"
	"github.com/alpacax/alpamon/v2/internal/protocol"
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
			store, err := planstep.Open(ctx, path, "s1", "prod")
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, store.Close()) })
			db, err := sql.Open("sqlite", path)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, db.Close()) })
			_, err = db.ExecContext(ctx, "UPDATE state SET anchor_boot = 0, anchor_wall = 0, floor = 0, admit_after = ?", int64(360*time.Second))
			require.NoError(t, err)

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
	original := localPlanStepStore
	t.Cleanup(func() { localPlanStepStore = original })
	localPlanStepStore = func() *planstep.Store {
		t.Error("an invalid grant reached durable admission")
		return nil
	}

	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	otherPublic, otherPrivate, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	require.NotEqual(t, public, otherPublic)
	server := newTestKeyServer(t, public, "k1")
	t.Cleanup(server.Close)

	legacy := &protocol.Command{ID: "c1", Shell: "system", Line: "uptime"}
	signCommand(t, legacy, "s1", private)
	grant := "{}"
	for _, mode := range []string{"monitor", "enforce"} {
		wc := &WebsocketClient{
			dispatcher:  &fakeDispatcher{},
			serverID:    "s1",
			signingMode: mode,
			keyManager:  signing.NewKeyManager(server.URL, 3600, "", server.Client()),
		}
		for _, tc := range []struct{ name, signature string }{
			{"unsigned", ""},
			{"legacy signature from the active key", legacy.Signature},
			{"signature from the wrong key", base64.StdEncoding.EncodeToString(ed25519.Sign(otherPrivate, []byte(grant)))},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				raw, err := json.Marshal(map[string]string{
					"query": "plan_step", "key_id": "k1",
					"grant": base64.StdEncoding.EncodeToString([]byte(grant)), "signature": tc.signature,
				})
				require.NoError(t, err)
				assert.Equal(t, outcomeContinue, wc.commandRequestHandler(raw))
			})
		}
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
