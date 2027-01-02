package configreceiver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pluginConfigID = "00000000-0000-0000-0000-000000000001"
	dhcpdConf      = "ddns-update-style none;"
)

// fakeServer captures REST traffic for one Receiver.Handle cycle so
// tests can assert on the apply report.
type fakeServer struct {
	*httptest.Server

	mu      sync.Mutex
	applied []map[string]any
}

func (fs *fakeServer) appliedCalls() []map[string]any {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	out := make([]map[string]any, len(fs.applied))
	copy(out, fs.applied)
	return out
}

// newFakeServer builds an httptest.Server that responds to the two
// REST endpoints the Receiver depends on: the config GET and the
// applied POST. The handlerOverride lets a single test customise the
// GET response without re-writing the boilerplate.
func newFakeServer(t *testing.T, body string, statusOverride int, hashOverride string) *fakeServer {
	t.Helper()
	fs := &fakeServer{}
	hash := sha256hex(body)
	if hashOverride != "" {
		hash = hashOverride
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/plugins/configs/"+pluginConfigID+"/", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			if statusOverride != 0 {
				w.WriteHeader(statusOverride)
				_, _ = w.Write([]byte("forced error"))
				return
			}
			_ = json.NewEncoder(w).Encode(configResponse{
				ID:         pluginConfigID,
				PluginType: "dhcp",
				ServerID:   "server-uuid",
				Version:    7,
				ConfigHash: hash,
				ConfigText: body,
			})
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("/api/plugins/configs/"+pluginConfigID+"/applied/", func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fs.mu.Lock()
		fs.applied = append(fs.applied, payload)
		fs.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	fs.Server = httptest.NewServer(mux)
	t.Cleanup(fs.Close)
	return fs
}

func newReceiver(fs *fakeServer, applier Applier) *Receiver {
	return &Receiver{
		Session: &scheduler.Session{
			BaseURL:       fs.URL,
			Client:        fs.Client(),
			Authorization: `id="test-id", key="test-key"`,
		},
		Applier: applier,
	}
}

// recordingApplier captures the envelopes it was asked to apply and
// optionally returns a pre-canned error.
type recordingApplier struct {
	envelopes []Envelope
	err       error
}

func (r *recordingApplier) Apply(_ context.Context, env Envelope) error {
	r.envelopes = append(r.envelopes, env)
	return r.err
}

func envelopeJSON(t *testing.T, files map[string]string, metadata map[string]any) string {
	t.Helper()
	rawMeta := map[string]json.RawMessage{}
	for k, v := range metadata {
		b, err := json.Marshal(v)
		require.NoError(t, err, "marshal metadata[%q]", k)
		rawMeta[k] = b
	}
	envBytes, err := json.Marshal(Envelope{Files: files, Metadata: rawMeta})
	require.NoError(t, err, "marshal envelope")
	return string(envBytes)
}

func TestHandleSuccess(t *testing.T) {
	body := envelopeJSON(t, map[string]string{"dhcpd.conf": dhcpdConf}, nil)
	fs := newFakeServer(t, body, 0, "")
	applier := &recordingApplier{}
	r := newReceiver(fs, applier)

	r.Handle(context.Background(), pluginConfigID)

	require.Len(t, applier.envelopes, 1, "expected 1 Apply call")
	assert.Equal(t, dhcpdConf, applier.envelopes[0].Files["dhcpd.conf"], "expected dhcpd.conf body")
	calls := fs.appliedCalls()
	require.Len(t, calls, 1, "expected 1 applied POST")
	assert.Equal(t, true, calls[0]["success"], "expected success=true")
	assert.Equal(t, sha256hex(body), calls[0]["applied_hash"], "applied_hash mismatch")
}

func TestHandleHashMismatchIsReported(t *testing.T) {
	body := envelopeJSON(t, map[string]string{"dhcpd.conf": dhcpdConf}, nil)
	fs := newFakeServer(t, body, 0, strings.Repeat("0", 64))
	applier := &recordingApplier{}
	r := newReceiver(fs, applier)

	r.Handle(context.Background(), pluginConfigID)

	require.Empty(t, applier.envelopes, "Applier must not be called on hash mismatch")
	calls := fs.appliedCalls()
	require.Len(t, calls, 1, "expected 1 applied POST")
	assert.Equal(t, false, calls[0]["success"], "expected success=false")
	assert.Equal(t, "hash mismatch", calls[0]["error"], "expected hash mismatch error")
}

func TestHandleEnvelopeDecodeFailureIsReported(t *testing.T) {
	body := "not-valid-json"
	fs := newFakeServer(t, body, 0, "")
	applier := &recordingApplier{}
	r := newReceiver(fs, applier)

	r.Handle(context.Background(), pluginConfigID)

	require.Empty(t, applier.envelopes, "Applier must not be called on envelope decode failure")
	calls := fs.appliedCalls()
	require.Len(t, calls, 1, "expected 1 applied POST")
	assert.Equal(t, false, calls[0]["success"], "expected success=false")
	errMsg, _ := calls[0]["error"].(string)
	assert.True(t, strings.HasPrefix(errMsg, "envelope decode:"), "expected envelope decode error prefix, got %q", errMsg)
}

func TestHandleApplierFailureIsReported(t *testing.T) {
	body := envelopeJSON(t, map[string]string{"dhcpd.conf": dhcpdConf}, nil)
	fs := newFakeServer(t, body, 0, "")
	applier := &recordingApplier{err: errors.New("dhcpd verification failed")}
	r := newReceiver(fs, applier)

	r.Handle(context.Background(), pluginConfigID)

	require.Len(t, applier.envelopes, 1, "Applier should be called even when it returns an error")
	calls := fs.appliedCalls()
	require.Len(t, calls, 1, "expected 1 applied POST")
	assert.Equal(t, false, calls[0]["success"], "expected success=false")
	assert.Equal(t, "dhcpd verification failed", calls[0]["error"], "expected applier's error string")
}

func TestHandleFetchFailureIsReported(t *testing.T) {
	fs := newFakeServer(t, "", http.StatusInternalServerError, "")
	applier := &recordingApplier{}
	r := newReceiver(fs, applier)

	r.Handle(context.Background(), pluginConfigID)

	require.Empty(t, applier.envelopes, "Applier must not be called when fetch fails")
	calls := fs.appliedCalls()
	require.Len(t, calls, 1, "expected 1 applied POST")
	assert.Equal(t, false, calls[0]["success"], "expected success=false")
	errMsg, _ := calls[0]["error"].(string)
	assert.True(t, strings.HasPrefix(errMsg, "fetch failed:"), "expected fetch failure error prefix, got %q", errMsg)
}

// Sanity check the local sha256hex helper against the stdlib so any
// drift between this and the server side is caught early.
func TestSha256HexMatchesStdlib(t *testing.T) {
	sum := sha256.Sum256([]byte(dhcpdConf))
	expected := hex.EncodeToString(sum[:])
	require.Equal(t, expected, sha256hex(dhcpdConf), "sha256hex drift")
}

func TestTruncateUTF8(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		maxBytes int
		want     string
	}{
		{"under cap", "hello", 100, "hello"},
		{"exact cap", "hello", 5, "hello"},
		{"plain ASCII over cap", "abcdefghij", 5, "abcde...(truncated)"},
		// "한글" = 6 bytes (3+3). Cap=4 lands mid-codepoint; should
		// pull back to byte 3 (end of first rune).
		{"korean rune-aligned", "한글ABC", 4, "한...(truncated)"},
		// Cap exactly on the second rune boundary keeps both glyphs.
		{"korean exact rune boundary", "한글ABC", 6, "한글...(truncated)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := truncateUTF8(c.input, c.maxBytes)
			require.Equal(t, c.want, got, "truncateUTF8(%q, %d)", c.input, c.maxBytes)
		})
	}
}

// TestReportErrorTruncates verifies the on-wire error body is
// truncated at maxReportedErrorBytes and stays valid UTF-8 even when
// the truncation boundary would otherwise split a multi-byte rune.
func TestReportErrorTruncates(t *testing.T) {
	fs := newFakeServer(t, dhcpdConf, 0, "")
	r := newReceiver(fs, &recordingApplier{})

	// Build an error string longer than the cap. Include some 3-byte
	// Korean runes near the boundary to exercise the UTF-8 alignment.
	huge := strings.Repeat("X", maxReportedErrorBytes-2) + "한글" + strings.Repeat("Y", 100)
	r.reportError(pluginConfigID, huge)

	fs.mu.Lock()
	defer fs.mu.Unlock()
	require.Len(t, fs.applied, 1, "expected 1 applied report")
	gotErr, _ := fs.applied[0]["error"].(string)
	require.True(t, strings.HasSuffix(gotErr, "...(truncated)"), "error not marked truncated: %q", gotErr)
	require.LessOrEqual(t, len(gotErr), maxReportedErrorBytes+len("...(truncated)"), "error too long")
	require.True(t, utf8.ValidString(gotErr), "truncated error is not valid UTF-8: %q", gotErr)
}

// TestApplyReportWireFormat locks the two applied-report bodies so the
// map-to-struct change stays byte-identical to the prior map literals.
func TestApplyReportWireFormat(t *testing.T) {
	okBytes, err := json.Marshal(applySuccess{Success: true, AppliedHash: "abc123"})
	require.NoError(t, err, "marshal applySuccess")
	require.Equal(t, `{"applied_hash":"abc123","success":true}`, string(okBytes), "applySuccess")

	errBytes, err := json.Marshal(applyError{Success: false, Error: "boom"})
	require.NoError(t, err, "marshal applyError")
	require.Equal(t, `{"error":"boom","success":false}`, string(errBytes), "applyError")
}

type panickingApplier struct{}

func (panickingApplier) Apply(context.Context, Envelope) error { panic("broken applier") }

func TestHandle_GivenApplierThatPanics_WhenUpdatesArrive_ThenEachIsReportedAsFailed(t *testing.T) {
	fs := newFakeServer(t, envelopeJSON(t, map[string]string{"dhcpd.conf": dhcpdConf}, nil), 0, "")
	r := newReceiver(fs, panickingApplier{})

	for range 2 {
		require.NotPanics(t, func() { r.Handle(t.Context(), pluginConfigID) })
	}

	calls := fs.appliedCalls()
	require.Len(t, calls, 2)
	for _, call := range calls {
		assert.Equal(t, false, call["success"])
		assert.Equal(t, "config update panicked", call["error"])
	}
}

func TestFailedResponseDiagnostic(t *testing.T) {
	old := log.Logger
	t.Cleanup(func() { log.Logger = old })
	var logs bytes.Buffer
	log.Logger = zerolog.New(&logs).Level(zerolog.InfoLevel)
	body := `{"code":"bad_1","detail":"response fixture"}`
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, body)
	}
	server := httptest.NewServer(http.HandlerFunc(handler))
	t.Cleanup(server.Close)
	r := newReceiver(&fakeServer{Server: server}, &recordingApplier{})
	r.Handle(t.Context(), pluginConfigID)
	assert.NotContains(t, logs.String(), "response fixture")
	assert.Contains(t, logs.String(), `"status":400`)
	assert.Contains(t, logs.String(), `"size":44`)
	assert.Equal(t, 2, strings.Count(logs.String(), `"code":"bad_1"`))
	log.Logger = zerolog.New(&logs)
	r.Handle(t.Context(), pluginConfigID)
	assert.Equal(t, 2, strings.Count(logs.String(), "response fixture"))
}

func TestMalformedConfigDiagnostics(t *testing.T) {
	old := log.Logger
	t.Cleanup(func() { log.Logger = old })
	var logs bytes.Buffer
	log.Logger = zerolog.New(&logs)
	body := `{"version":999999999999999}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	r := newReceiver(&fakeServer{Server: server}, &recordingApplier{})
	r.Handle(t.Context(), pluginConfigID)
	assert.NotContains(t, logs.String(), "999999")
	assert.Contains(t, logs.String(), "27 bytes")
	logs.Reset()
	r = newReceiver(newFakeServer(t, "bad envelope", 0, ""), &recordingApplier{})
	r.Handle(t.Context(), pluginConfigID)
	assert.Contains(t, logs.String(), `"size":12`)
	assert.Contains(t, logs.String(), "SyntaxError")
}
