package runner

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/accessoutbox"
	"github.com/alpacax/alpamon/v2/pkg/accessoutbox/accessoutboxtest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	loginFrameStart = `{"type":"session_event","username":"root","service":"sshd","rhost":"192.0.2.24","pid":712345,"ppid":712340`
	testFingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func TestLoginEvidence(t *testing.T) {
	t.Run("old_report_unknown", func(t *testing.T) {
		am, outbox := newSessionEventTestAuthManager(t)
		am.detectLocalAccess = true
		require.True(t, sendLoginFrame(t, am, loginFrameStart+"}").Received)
		rows := outboxRows(t, outbox)
		require.Len(t, rows, 1)
		var body map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rows[0].Payload, &body))
		assert.JSONEq(t, `"root"`, string(body["username"]))
		assert.NotContains(t, body, "factors")
		assert.NotContains(t, body, "capture")
	})
	t.Run("late_unknown_remains_visible", func(t *testing.T) {
		const oldRecord = `{"event_id":"pre-upgrade","username":"root","service":"sshd","pid":712345,"ppid":712340,"timestamp":"2026-12-07T00:00:00Z"}`
		clock := newFakeOutboxClock()
		store := accessoutboxtest.NewMemStore()
		saved := time.Date(2026, time.December, 7, 0, 0, 0, 0, time.UTC)
		clock.Advance(saved.Add(time.Hour).Sub(clock.Now()))
		stored, _, err := store.Insert(context.Background(), []accessoutbox.Row{{
			ID: "pre-upgrade", Payload: []byte(oldRecord), CreatedAt: saved,
		}}, 10)
		require.NoError(t, err)
		require.Equal(t, 1, stored)
		sender := &fakeAccessEventSender{}
		outbox := newTestOutboxOn(t, store, clock, sender)
		outbox.drainOnce(context.Background())
		sends := sender.sentEvents()
		require.Len(t, sends, 1)
		body, err := json.Marshal(sends[0].body)
		require.NoError(t, err)
		assert.JSONEq(t, strings.TrimSuffix(oldRecord, "}")+`,"held_seconds":3600}`, string(body))
		assert.Empty(t, store.Rows())
	})
	t.Run("openssh_pam_factor_matrix", testLoginEvidenceMatrix)
}

func testLoginEvidenceMatrix(t *testing.T) {
	const password = `{"method":"password","submethod":"pam"}`
	const keyboard = `{"method":"keyboard-interactive","submethod":"pam"}`
	const publicKey = `{"method":"publickey","submethod":"sk-ssh-ed25519@openssh.com","fingerprint":"` + testFingerprint + `"}`
	const certificateFields = `"method":"certificate","submethod":"ssh-ed25519-cert-v01@openssh.com","certificate_fingerprint":"` + testFingerprint + `","ca_fingerprint":"` + testFingerprint + `"`
	const certificateWithoutID = `{` + certificateFields + `}`
	const certificate = `{"method":"certificate","submethod":"ssh-ed25519-cert-v01@openssh.com","certificate_fingerprint":"` + testFingerprint + `","certificate_id":"test identifier","ca_fingerprint":"` + testFingerprint + `"}`
	const complete = `,"capture":{"v":1,"status":"complete"}`
	const missing = `,"capture":{"v":1,"status":"missing"}`
	const validPrefix = password + "," + keyboard + "," + publicKey + "," + certificate + "," + publicKey
	longSubmethod := strings.Repeat("x", 65)
	passwordWithInvalidSubmethod := `{"method":"password","submethod":"` + longSubmethod + `"}`
	keyboardWithInvalidSubmethod := `{"method":"keyboard-interactive","submethod":"` + longSubmethod + `"}`
	tests := []struct {
		name    string
		service string
		extra   string
		status  string
		factors string
	}{
		{name: "ordered steps", extra: complete + `,"factors":[` + validPrefix + `,{"method":"hostbased"}]`, status: "complete", factors: `[` + validPrefix + `,{"method":"hostbased"}]`},
		{name: "verdict unavailable", extra: missing, status: "missing"},
		{name: "empty certificate ID omitted", extra: complete + `,"factors":[{` + certificateFields + `,"certificate_id":""}]`, status: "complete", factors: `[` + certificateWithoutID + `]`},
		{name: "malformed", extra: `,"capture":{"v":1,"status":"malformed"}`, status: "malformed"},
		{name: "malformed envelope", extra: `,"capture":{"v":1,"status":17},"factors":[` + password + `]`, status: "malformed"},
		{name: "null capture version", extra: `,"capture":{"v":null,"status":"complete"},"factors":[` + password + `]`, status: "malformed"},
		{name: "string capture version", extra: `,"capture":{"v":"1","status":"complete"},"factors":[` + password + `]`, status: "malformed"},
		{name: "decimal capture version", extra: `,"capture":{"v":1.0,"status":"complete"},"factors":[` + password + `]`, status: "malformed"},
		{name: "duplicate capture version", extra: `,"capture":{"v":2,"v":1,"status":"complete"},"factors":[` + password + `]`, status: "malformed"},
		{name: "duplicate capture status", extra: `,"capture":{"v":1,"status":"missing","status":"complete"},"factors":[` + password + `]`, status: "malformed"},
		{name: "duplicate top-level capture with complete last", extra: missing + complete + `,"factors":[` + password + `]`, status: "malformed"},
		{name: "duplicate top-level capture with missing last", extra: complete + missing + `,"factors":[` + password + `]`, status: "malformed"},
		{name: "duplicate top-level factors", extra: complete + `,"factors":[` + password + `],"factors":[` + keyboard + `]`, status: "malformed"},
		{name: "duplicate top-level factors without capture", extra: `,"factors":[],"factors":[` + password + `]`, status: "malformed"},
		{name: "wrong case capture object keys", extra: `,"capture":{"V":1,"STATUS":"complete"},"factors":[` + password + `]`, status: "malformed"},
		{name: "wrong case status key", extra: `,"capture":{"v":1,"STATUS":"complete"},"factors":[` + password + `]`, status: "malformed"},
		{name: "wrong case top-level capture key", extra: `,"Capture":{"v":1,"status":"complete"},"factors":[` + password + `]`},
		{name: "wrong case top-level factors key", extra: complete + `,"FACTORS":[` + password + `]`, status: "malformed"},
		{name: "malformed list", extra: complete + `,"factors":{"method":"password"}`, status: "malformed"},
		{name: "complete without factors", extra: complete, status: "malformed"},
		{name: "partial without factors", extra: `,"capture":{"v":1,"status":"partial"},"factors":[]`, status: "malformed"},
		{name: "key fields required", extra: complete + `,"factors":[{"method":"publickey","submethod":"ssh-ed25519"},{"method":"certificate","submethod":"ssh-ed25519-cert-v01@openssh.com","certificate_fingerprint":"` + testFingerprint + `"}]`, status: "malformed"},
		{name: "unsupported version", extra: `,"capture":{"v":2,"status":"complete"},"factors":[` + password + `]`, status: "unsupported"},
		{name: "unsupported service capture", extra: `,"capture":{"v":1,"status":"unsupported"},"factors":[` + password + `]`, status: "unsupported"},
		{name: "non-SSH service", service: "login", extra: complete + `,"factors":[` + password + `]`, status: "unsupported"},
		{name: "excess factors", extra: complete + `,"factors":[` + strings.Repeat(password+",", 8) + keyboard + `]`, status: "partial", factors: `[` + strings.Repeat(password+",", 7) + password + `]`},
		{name: "invalid submethod on the only step", extra: complete + `,"factors":[` + passwordWithInvalidSubmethod + `]`,
			status: "partial", factors: `[{"method":"password"}]`},
		{name: "invalid submethods preserve step order", extra: complete + `,"factors":[` + passwordWithInvalidSubmethod + `,` + keyboardWithInvalidSubmethod + `]`,
			status: "partial", factors: `[{"method":"password"},{"method":"keyboard-interactive"}]`},
		{name: "method-specific fields", extra: complete + `,"factors":[` +
			`{"method":"password","submethod":"pam","fingerprint":"` + testFingerprint + `"},` +
			`{"method":"other","submethod":"gssapi-with-mic","fingerprint":"` + testFingerprint + `"},` +
			`{"method":"publickey","submethod":"ssh-ed25519","fingerprint":"` + testFingerprint + `","certificate_id":"test-invalid-value"}]`,
			status: "partial", factors: `[` + password + `,{"method":"other"},{"method":"publickey","submethod":"ssh-ed25519","fingerprint":"` + testFingerprint + `"}]`},
		{name: "unknown casing", extra: complete + `,"factors":[{"method":"password","Submethod":"test-invalid-value"}]`, status: "complete", factors: `[{"method":"password"}]`},
		{name: "invalid fields and unknown keys", extra: complete + `,"factors":[` +
			`{"method":"publickey","submethod":"ssh-ed25519","fingerprint":"test-invalid-value"},` +
			passwordWithInvalidSubmethod + `,` +
			`{"method":"password","submethod":"test-invalid-value/"},` +
			`{` + certificateFields + `,"certificate_id":"test-invalid-value\t"},` +
			`{` + certificateFields + `,"certificate_id":"` + strings.Repeat("x", 257) + `"},` +
			`{"method":"hostbased","submethod":"test-host","hostname":"test-invalid-value"},` +
			`{"method":"unknown","unexpected":"test-invalid-value"},null,` +
			`{"method":"other","raw":"test-invalid-value"}],"brokers":[{"reported_identity":"test-invalid-value"}],"credential_provenance":"host-reported"`,
			status: "partial", factors: `[{"method":"password"},{"method":"password"},` + certificateWithoutID + `,` + certificateWithoutID + `,{"method":"hostbased"},{"method":"other"}]`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogsSync(t)
			zerolog.SetGlobalLevel(zerolog.DebugLevel)
			clock := newFakeOutboxClock()
			store := accessoutboxtest.NewMemStore()
			before := newTestOutboxOn(t, store, clock, &fakeAccessEventSender{})
			am := newTestAuthManager()
			am.outbox = before
			am.detectLocalAccess = true
			prefix := loginFrameStart
			if tc.service != "" {
				prefix = strings.Replace(prefix, `"sshd"`, `"`+tc.service+`"`, 1)
			}
			require.True(t, sendLoginFrame(t, am, prefix+tc.extra+"}").Received)
			rows := store.Rows()
			require.Len(t, rows, 1)
			assert.NotContains(t, string(rows[0].Payload), "test-invalid-value")
			assert.NotContains(t, logs.String(), "test-invalid-value")
			assertLoginEvidenceBody(t, rows[0].Payload, tc.status, tc.factors)
			require.True(t, before.stop(5*time.Second))

			clock.Advance(rows[0].CreatedAt.Add(time.Hour).Sub(clock.Now()))
			sender := &fakeAccessEventSender{}
			after := newTestOutboxOn(t, store, clock, sender)
			after.drainOnce(context.Background())
			sends := sender.sentEvents()
			require.Len(t, sends, 1)
			assert.Equal(t, rows[0].ID, sends[0].event.EventID)
			assert.Equal(t, rows[0].CreatedAt, sends[0].event.Timestamp)
			assert.EqualValues(t, 3600, sends[0].event.HeldSeconds)
			body, err := json.Marshal(sends[0].body)
			require.NoError(t, err)
			assertLoginEvidenceBody(t, body, tc.status, tc.factors)
			assert.Empty(t, store.Rows())
		})
	}
}

func sendLoginFrame(t *testing.T, am *AuthManager, wire string) SessionEventResponse {
	t.Helper()
	server, client := newSessionEventPipe(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		am.handleSudoRequest(server)
	}()
	require.NoError(t, client.SetWriteDeadline(time.Now().Add(time.Second)))
	_, err := client.Write([]byte(wire))
	require.NoError(t, err)
	ack := readSessionEventAck(t, client)
	<-done
	am.outbox.flush()
	return ack
}

func assertLoginEvidenceBody(t *testing.T, payload []byte, status, factors string) {
	t.Helper()
	var body map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(payload, &body))
	assert.NotContains(t, body, "brokers")
	assert.NotContains(t, body, "credential_provenance")
	assert.NotContains(t, body, "method_gap")
	if status == "" {
		assert.NotContains(t, body, "capture")
	} else {
		assert.JSONEq(t, `{"v":1,"status":"`+status+`"}`, string(body["capture"]))
	}
	if factors != "" {
		assert.JSONEq(t, factors, string(body["factors"]))
	} else {
		assert.NotContains(t, body, "factors")
	}
}

func TestLoginEvidenceFitsSocketFrame(t *testing.T) {
	legacy := strings.Replace(loginFrameStart, "192.0.2.24", strings.Repeat(`\u0001`, 256), 1) +
		`,"tty":"` + strings.Repeat(`\u0002`, 256) + `"`
	factor := `{"method":"certificate","submethod":"ssh-ed25519-cert-v01@openssh.com","certificate_id":"` + strings.Repeat(`\"`, 256) +
		`","certificate_fingerprint":"` + testFingerprint + `","ca_fingerprint":"` + testFingerprint + `"}`
	complete := legacy + `,"capture":{"v":1,"status":"complete"},"factors":[` + strings.Repeat(factor+",", 7) + factor + `]}`
	require.Greater(t, len(complete), authSocketReadBufferSize)
	_, err := readAuthRequest(strings.NewReader(complete), func() {})
	assert.ErrorIs(t, err, errAuthFrameTooLarge)

	// A sender whose frame overflows keeps the legacy envelope and a prefix of the evidence.
	bounded := legacy + `,"capture":{"v":1,"status":"partial"},"factors":[` + strings.Repeat(factor+",", 5) + factor + `]}`
	assert.LessOrEqual(t, len(bounded), authSocketReadBufferSize)
	am, outbox := newSessionEventTestAuthManager(t)
	am.detectLocalAccess = true
	require.True(t, sendLoginFrame(t, am, bounded).Received)
	rows := outboxRows(t, outbox)
	require.Len(t, rows, 1)
	assertLoginEvidenceBody(t, rows[0].Payload, "partial", `[`+strings.Repeat(factor+",", 5)+factor+`]`)
}
