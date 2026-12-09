package runner

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/signing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testServerID = "server-456"

// newTestKeyServer creates a test HTTP server that serves a public key.
func newTestKeyServer(t *testing.T, pub ed25519.PublicKey, keyID string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeTestSigningKey(t, w, pub, keyID)
	}))
}

func writeTestSigningKey(t *testing.T, w http.ResponseWriter, pub ed25519.PublicKey, keyID string) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{
		"algorithm":  "Ed25519",
		"public_key": base64.StdEncoding.EncodeToString(pub),
		"key_id":     keyID,
		"valid_from": "2026-01-01T00:00:00Z",
	}))
}

// signCommand signs a command with the given private key and server ID.
func signCommand(t *testing.T, cmd *protocol.Command, serverID string, priv ed25519.PrivateKey) {
	t.Helper()
	payload := signing.BuildCanonicalPayload(cmd, serverID)
	sig := ed25519.Sign(priv, payload)
	cmd.Signature = base64.StdEncoding.EncodeToString(sig)
}

func TestVerifyCommandSignature_InternalBypass(t *testing.T) {
	wc := &WebsocketClient{
		signingMode: "enforce",
		keyManager:  signing.NewKeyManager("http://localhost:9999", 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:    "cmd-1",
		Shell: "internal",
		Line:  "ping",
	}

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "skipped", string(outcome))
	assert.NoError(t, err, "internal commands should bypass verification")
}

// Only "internal" bypasses signature verification. File commands carry a
// signature like system commands do, and the file-hash check is independent of
// it: neither one stands in for the other.
func TestVerifyCommandSignature_FileShellIsNotBypassed(t *testing.T) {
	wc := &WebsocketClient{
		signingMode: "enforce",
		keyManager:  signing.NewKeyManager("http://localhost:9999", 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:    "cmd-1",
		Shell: "file",
		Line:  "/bin/bash /opt/deploy.sh --fast",
		Data:  `{"path":"/opt/deploy.sh","interpreter":"/bin/bash","args":["--fast"],"sha256":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}`,
	}

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "unsigned", string(outcome))
	require.Error(t, err, "file commands must not bypass signature verification")
	assert.Equal(t, rejectReasonUnsigned, err.Error())
}

// A signed file command passes verification on the same terms as a system one.
// The canonical payload covers Data on this lane precisely because it is NOT
// verified separately: the digest inside it is its own expected value, so a
// signature omitting it would leave a rewritten payload verifying against
// itself. See BuildCanonicalPayload.
func TestVerifyCommandSignature_FileShellValidSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	srv := newTestKeyServer(t, pub, "kid-1")
	defer srv.Close()

	wc := &WebsocketClient{
		signingMode: "enforce",
		serverID:    testServerID,
		keyManager:  signing.NewKeyManager(srv.URL, 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:         "cmd-1",
		Shell:      "file",
		Line:       "/bin/bash /opt/deploy.sh --fast",
		User:       "root",
		Group:      "root",
		AnalyzedAt: "2026-03-01T12:00:00+00:00",
		KeyID:      "kid-1",
		Data:       `{"path":"/opt/deploy.sh","interpreter":"/bin/bash","args":["--fast"],"sha256":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}`,
	}
	signCommand(t, cmd, testServerID, priv)

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.NoError(t, err)
	assert.Equal(t, "verified", string(outcome))
}

func TestVerifyCommandSignature_UnsignedMonitorMode(t *testing.T) {
	wc := &WebsocketClient{
		signingMode: "monitor",
		keyManager:  signing.NewKeyManager("http://localhost:9999", 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:    "cmd-1",
		Shell: "system",
		Line:  "whoami",
	}

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "unsigned", string(outcome))
	assert.NoError(t, err, "monitor mode should allow unsigned commands")
}

// The file lane enforces whatever the fleet mode says, so an unsigned file
// command is refused in monitor mode where an unsigned system command runs.
// The pair above and below is the point: monitor still means monitor
// everywhere else.
func TestVerifyCommandSignature_UnsignedFileCommandIsRefusedInMonitorMode(t *testing.T) {
	wc := &WebsocketClient{
		signingMode: "monitor",
		keyManager:  signing.NewKeyManager("http://localhost:9999", 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:    "cmd-1",
		Shell: "file",
		Line:  "/bin/bash /opt/deploy.sh",
		Data:  `{"path":"/opt/deploy.sh","interpreter":"/bin/bash","args":[],"sha256":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}`,
	}

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "unsigned", string(outcome))
	require.Error(t, err, "the file lane must refuse an unsigned command in monitor mode")
	assert.Equal(t, rejectReasonUnsigned, err.Error())
}

// Monitor mode runs a system command whose signature does not verify. That is
// what monitor means, and the file-lane test below has to differ from it or the
// lane rule is a blanket flip to enforce rather than a lane rule.
func TestVerifyCommandSignature_MisSignedSystemCommandStillRunsInMonitorMode(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	_, otherPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	srv := newTestKeyServer(t, pub, "kid-1")
	defer srv.Close()

	wc := &WebsocketClient{
		signingMode: "monitor",
		serverID:    testServerID,
		keyManager:  signing.NewKeyManager(srv.URL, 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:         "cmd-1",
		Shell:      "system",
		Line:       "echo hello",
		User:       "root",
		Group:      "root",
		AnalyzedAt: "2026-03-01T12:00:00+00:00",
		KeyID:      "kid-1",
	}
	signCommand(t, cmd, testServerID, otherPriv)

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.NoError(t, err)
	assert.Equal(t, "signature_mismatch", string(outcome))
}

// A file command is refused when its structured payload no longer matches its signature.
func TestVerifyCommandSignature_MisSignedFileCommandIsRefusedInMonitorMode(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	srv := newTestKeyServer(t, pub, "kid-1")
	defer srv.Close()

	wc := &WebsocketClient{
		signingMode: "monitor",
		serverID:    testServerID,
		keyManager:  signing.NewKeyManager(srv.URL, 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:         "cmd-1",
		Shell:      "file",
		Line:       "/bin/bash /opt/deploy.sh",
		User:       "root",
		Group:      "root",
		AnalyzedAt: "2026-03-01T12:00:00+00:00",
		KeyID:      "kid-1",
		Data:       `{"path":"/opt/deploy.sh","interpreter":"/bin/bash","args":[],"sha256":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}`,
	}
	signCommand(t, cmd, testServerID, priv)
	outcome, err := wc.verifyCommandSignature(cmd)
	require.NoError(t, err, "the signature must verify before it is broken")
	assert.Equal(t, "verified", string(outcome))

	cmd.Data = `{"path":"/opt/other.sh","interpreter":"/bin/bash","args":[],"sha256":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}`

	outcome, err = wc.verifyCommandSignature(cmd)
	assert.Equal(t, "signature_mismatch", string(outcome))
	require.Error(t, err, "a rewritten instruction must not execute in monitor mode")
	assert.Equal(t, rejectReasonSignatureMismatch, err.Error())
}

// A file command requires a signing key in monitor mode as well as enforce mode.
func TestVerifyCommandSignature_KeyUnavailableRefusesFileCommandInMonitorMode(t *testing.T) {
	wc := &WebsocketClient{
		signingMode: "monitor",
		serverID:    testServerID,
		keyManager:  signing.NewKeyManager("http://127.0.0.1:9999", 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:         "cmd-1",
		Shell:      "file",
		Line:       "/bin/bash /opt/deploy.sh",
		User:       "root",
		Group:      "root",
		AnalyzedAt: "2026-03-01T12:00:00+00:00",
		KeyID:      "kid-1",
		Signature:  base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
		Data:       `{"path":"/opt/deploy.sh","interpreter":"/bin/bash","args":[],"sha256":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}`,
	}

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "key_unavailable", string(outcome))
	require.Error(t, err, "an unverifiable file command must not run")
	assert.Equal(t, rejectReasonKeyUnavailable, err.Error())
}

func TestVerifyCommandSignature_UnsignedEnforceMode(t *testing.T) {
	wc := &WebsocketClient{
		signingMode: "enforce",
		keyManager:  signing.NewKeyManager("http://localhost:9999", 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:    "cmd-1",
		Shell: "system",
		Line:  "whoami",
	}

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "unsigned", string(outcome))
	require.Error(t, err, "enforce mode should reject unsigned commands")
	assert.Equal(t, rejectReasonUnsigned, err.Error())
}

func TestVerifyCommandSignature_ValidSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	keyID := "test-key-1"
	server := newTestKeyServer(t, pub, keyID)
	defer server.Close()

	wc := &WebsocketClient{
		signingMode: "enforce",
		serverID:    testServerID,
		keyManager:  signing.NewKeyManager(server.URL, 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:         "cmd-123",
		Shell:      "system",
		Line:       "echo hello",
		User:       "root",
		Group:      "root",
		AnalyzedAt: "2026-03-01T12:00:00+00:00",
		KeyID:      keyID,
	}
	signCommand(t, cmd, testServerID, priv)

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "verified", string(outcome))
	assert.NoError(t, err, "valid signature should pass")
}

func TestVerifyCommandSignature_InvalidSignature(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	// Sign with a different key
	_, differentPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	keyID := "test-key-1"
	server := newTestKeyServer(t, pub, keyID)
	defer server.Close()

	wc := &WebsocketClient{
		signingMode: "enforce",
		serverID:    testServerID,
		keyManager:  signing.NewKeyManager(server.URL, 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:         "cmd-123",
		Shell:      "system",
		Line:       "echo hello",
		User:       "root",
		Group:      "root",
		AnalyzedAt: "2026-03-01T12:00:00+00:00",
		KeyID:      keyID,
	}
	signCommand(t, cmd, testServerID, differentPriv)

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "signature_mismatch", string(outcome))
	require.Error(t, err, "invalid signature should fail")
	assert.Equal(t, rejectReasonSignatureMismatch, err.Error())
}

func TestVerifyCommandSignature_KeyRotation(t *testing.T) {
	oldPub, oldPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	newPub, newPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	oldKeyID := "old-key-1"
	newKeyID := "new-key-1"
	var fetchCount atomic.Int32

	// Server simulates key rotation: first request returns old key,
	// subsequent requests return new key (the rotated active key).
	// No ?key_id query — alpamon fetches by environment, not by relay-provided key_id.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := fetchCount.Add(1)
		if n == 1 {
			writeTestSigningKey(t, w, oldPub, oldKeyID)
			return
		}
		writeTestSigningKey(t, w, newPub, newKeyID)
	}))
	defer server.Close()

	wc := &WebsocketClient{
		signingMode: "enforce",
		serverID:    testServerID,
		keyManager:  signing.NewKeyManager(server.URL, 3600, "", nil),
	}

	// Pre-populate cache with old key
	cmdOld := &protocol.Command{
		ID:         "cmd-old",
		Shell:      "system",
		Line:       "whoami",
		User:       "root",
		Group:      "root",
		AnalyzedAt: "2026-03-01T12:00:00+00:00",
		KeyID:      oldKeyID,
	}
	signCommand(t, cmdOld, testServerID, oldPriv)
	outcome, err := wc.verifyCommandSignature(cmdOld)
	assert.Equal(t, "verified", string(outcome))
	require.NoError(t, err, "command signed with old key should pass initially")

	// Command signed with new key + new key_id. kid mismatch triggers
	// env-scoped refresh, which returns the rotated active key.
	cmdNew := &protocol.Command{
		ID:         "cmd-new",
		Shell:      "system",
		Line:       "whoami",
		User:       "root",
		Group:      "root",
		AnalyzedAt: "2026-03-01T12:00:00+00:00",
		KeyID:      newKeyID,
	}
	signCommand(t, cmdNew, testServerID, newPriv)

	outcome, err = wc.verifyCommandSignature(cmdNew)
	assert.Equal(t, "verified", string(outcome))
	assert.NoError(t, err, "command signed with new key should succeed after env-scoped refresh")
}

func TestVerifyCommandSignature_KeyUnavailableMonitorMode(t *testing.T) {
	// AI server returns 500
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	wc := &WebsocketClient{
		signingMode: "monitor",
		keyManager:  signing.NewKeyManager(server.URL, 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:        "cmd-1",
		Shell:     "system",
		Line:      "whoami",
		Signature: "some-signature",
	}

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "key_unavailable", string(outcome))
	assert.NoError(t, err, "monitor mode should allow when key unavailable")
}

func TestVerifyCommandSignature_KeyUnavailableEnforceMode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	wc := &WebsocketClient{
		signingMode: "enforce",
		keyManager:  signing.NewKeyManager(server.URL, 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:        "cmd-1",
		Shell:     "system",
		Line:      "whoami",
		Signature: "some-signature",
	}

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "key_unavailable", string(outcome))
	require.Error(t, err, "enforce mode should reject when key unavailable")
	assert.Equal(t, rejectReasonKeyUnavailable, err.Error())
}

func TestVerifyCommandSignature_InvalidSignatureMonitorMode(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	// Sign with a different key
	_, differentPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	keyID := "test-key-1"
	server := newTestKeyServer(t, pub, keyID)
	defer server.Close()

	wc := &WebsocketClient{
		signingMode: "monitor",
		serverID:    testServerID,
		keyManager:  signing.NewKeyManager(server.URL, 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:         "cmd-123",
		Shell:      "system",
		Line:       "echo hello",
		User:       "root",
		Group:      "root",
		AnalyzedAt: "2026-03-01T12:00:00+00:00",
		KeyID:      keyID,
	}
	signCommand(t, cmd, testServerID, differentPriv)

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "signature_mismatch", string(outcome))
	assert.NoError(t, err, "monitor mode should allow execution even with invalid signature")
}

func TestVerifyCommandSignature_WithoutKeyID(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	server := newTestKeyServer(t, pub, "default-key")
	defer server.Close()

	wc := &WebsocketClient{
		signingMode: "enforce",
		serverID:    testServerID,
		keyManager:  signing.NewKeyManager(server.URL, 3600, "", nil),
	}

	cmd := &protocol.Command{
		ID:         "cmd-123",
		Shell:      "system",
		Line:       "echo hello",
		User:       "root",
		Group:      "root",
		AnalyzedAt: "2026-03-01T12:00:00+00:00",
		// No KeyID: uses GetPublicKey() instead of GetPublicKeyForKID()
	}
	signCommand(t, cmd, testServerID, priv)

	outcome, err := wc.verifyCommandSignature(cmd)
	assert.Equal(t, "verified", string(outcome))
	assert.NoError(t, err, "should work without key_id using default key")
}

func TestVerifyCommandSignature_RefreshWithoutKeyID(t *testing.T) {
	oldPub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	newPub, newPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	for _, tc := range []struct {
		name       string
		refreshKey ed25519.PublicKey
		outcome    string
		mode       string
		reject     bool
	}{
		{"rotated key", newPub, "verified", "enforce", false},
		{"refresh failed", nil, "signature_mismatch", "enforce", true},
		{"still mismatched", oldPub, "signature_mismatch", "enforce", true},
		{"monitor refresh failed", nil, "signature_mismatch", "monitor", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fetches atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if fetches.Add(1) == 1 {
					writeTestSigningKey(t, w, oldPub, "old-key")
					return
				}
				if tc.refreshKey == nil {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				writeTestSigningKey(t, w, tc.refreshKey, "active-key")
			}))
			defer server.Close()
			wc := &WebsocketClient{
				signingMode: tc.mode,
				serverID:    testServerID,
				keyManager:  signing.NewKeyManager(server.URL, 3600, "", nil),
			}
			cmd := &protocol.Command{ID: "cmd-1", Shell: "system", Line: "ping"}
			signCommand(t, cmd, testServerID, newPriv)

			outcome, err := wc.verifyCommandSignature(cmd)
			assert.Equal(t, tc.outcome, string(outcome))
			assert.EqualValues(t, 2, fetches.Load())
			if tc.reject {
				assert.EqualError(t, err, "signature_mismatch")
				assert.ErrorIs(t, err, signing.ErrSignatureMismatch)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestVerifyCommandSignature_MalformedSignature(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	server := newTestKeyServer(t, pub, "test-key")
	defer server.Close()
	for _, mode := range []string{"monitor", "enforce"} {
		t.Run(mode, func(t *testing.T) {
			wc := &WebsocketClient{
				signingMode: mode,
				serverID:    testServerID,
				keyManager:  signing.NewKeyManager(server.URL, 3600, "", nil),
			}
			for _, signature := range []string{"!", "YQ=="} {
				cmd := &protocol.Command{ID: "cmd-1", Shell: "system", Signature: signature, KeyID: "test-key"}
				outcome, err := wc.verifyCommandSignature(cmd)
				assert.Equal(t, "invalid_signature", string(outcome))
				if mode == "enforce" {
					assert.EqualError(t, err, "invalid_signature")
				} else {
					assert.NoError(t, err)
				}
			}
		})
	}
}

func TestRejectionError_ReasonAndUnwrap(t *testing.T) {
	inner := errors.New("detailed internal error")
	re := newRejection(rejectReasonInvalidSignature, inner)

	// Error() returns only the fixed reason string (sent to server)
	assert.Equal(t, rejectReasonInvalidSignature, re.Error())

	// Unwrap() returns the detailed error (for local logging)
	assert.Equal(t, inner, errors.Unwrap(re))
	assert.ErrorIs(t, re, inner)
}

func TestRejectCommandURL(t *testing.T) {
	// Verify the reject URL format is correct
	assert.Equal(t, "/api/events/commands/cmd-123/reject/",
		fmt.Sprintf(eventCommandRejectURL, "cmd-123"))
}
