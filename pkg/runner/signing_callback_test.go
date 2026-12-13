package runner

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/signing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type inlineCommandSubmitter func(func() error)

func (submit inlineCommandSubmitter) Submit(_ context.Context, run func() error) error {
	submit(run)
	return nil
}

type signingCallback struct {
	method string
	path   string
	body   string
}

type signingCallbackRecorder struct {
	keyResponse string
	callbacks   []signingCallback
}

func (r *signingCallbackRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodGet && req.URL.Path == "/api/commands/public-key/" {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(r.keyResponse))}, nil
	}
	if strings.HasPrefix(req.URL.Path, "/api/events/commands/") {
		var body []byte
		if req.Body != nil {
			var err error
			body, err = io.ReadAll(req.Body)
			if err := errors.Join(err, req.Body.Close()); err != nil {
				return nil, err
			}
		}
		r.callbacks = append(r.callbacks, signingCallback{req.Method, req.URL.Path, string(body)})
	} else if req.Body != nil {
		if err := req.Body.Close(); err != nil {
			return nil, err
		}
	}
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func TestCommandRequestHandler_ReportsSignatureVerification(t *testing.T) {
	const keyID = "test-key"
	const baseURL = "http://example.test"
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	_, otherPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	keyResponse := httptest.NewRecorder()
	writeTestSigningKey(t, keyResponse, pub, keyID)

	for _, tc := range []struct {
		name       string
		shell      string
		mode       string
		signingKey ed25519.PrivateKey
		callback   string
		body       string
		runs       bool
	}{
		{"unsigned monitor command", "system", "monitor", nil, "ack", `{"verification_outcome":"unsigned"}`, true},
		{"file failure", "file", "monitor", nil, "reject", `{"reason":"unsigned_command","verification_outcome":"unsigned"}`, false},
		{"internal bypass", "internal", "enforce", nil, "ack", `{"verification_outcome":"skipped"}`, true},
		{"verified", "system", "enforce", priv, "ack", `{"verification_outcome":"verified"}`, true},
		{"system mismatch in enforce mode", "system", "enforce", otherPriv, "reject", `{"reason":"signature_mismatch","verification_outcome":"signature_mismatch"}`, false},
		{"system mismatch in monitor mode", "system", "monitor", otherPriv, "ack", `{"verification_outcome":"signature_mismatch"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &protocol.Command{ID: "cmd-1", Shell: tc.shell, Line: "ping"}
			if tc.signingKey != nil {
				cmd.KeyID = keyID
				signCommand(t, cmd, testServerID, tc.signingKey)
			}
			frame, err := json.Marshal(protocol.Message{Query: protocol.MessageTypeCommand, Command: cmd})
			require.NoError(t, err)

			synctest.Test(t, func(t *testing.T) {
				previousSettings, previousQueue := config.GlobalSettings, scheduler.Rqueue
				t.Cleanup(func() {
					config.GlobalSettings, scheduler.Rqueue = previousSettings, previousQueue
				})
				config.GlobalSettings = config.Settings{HTTPThreads: 1}
				recorder := &signingCallbackRecorder{keyResponse: keyResponse.Body.String()}
				client := &http.Client{Transport: recorder}
				cm := agent.NewContextManager()
				reporters := scheduler.StartReporters(&scheduler.Session{
					BaseURL: baseURL,
					Client:  client,
				}, cm)
				defer func() { require.NoError(t, reporters.Shutdown(time.Second)) }()

				var callbacksAtSubmission []signingCallback
				submitter := inlineCommandSubmitter(func(run func() error) {
					// Let the reporter drain before an available worker starts the job.
					synctest.Wait()
					callbacksAtSubmission = slices.Clone(recorder.callbacks)
					assert.NoError(t, run())
				})
				dispatcher := &cancelTestDispatcher{}
				wc := &WebsocketClient{
					ctxManager: cm, pool: submitter, dispatcher: dispatcher,
					signingMode: tc.mode, serverID: testServerID,
					keyManager: signing.NewKeyManager(baseURL, 3600, "", client),
				}
				assert.Equal(t, outcomeContinue, wc.commandRequestHandler(frame))
				synctest.Wait()
				callbacks := recorder.callbacks
				if tc.runs {
					callbacks = callbacksAtSubmission
				}
				require.Len(t, callbacks, 1, "the callback must precede any command submission")
				callback := callbacks[0]
				assert.Equal(t, http.MethodPost, callback.method)
				assert.Equal(t, "/api/events/commands/cmd-1/"+tc.callback+"/", callback.path)
				assert.JSONEq(t, tc.body, callback.body)
				if !tc.runs {
					assert.Zero(t, dispatcher.calls.Load())
					return
				}
				assert.EqualValues(t, 1, dispatcher.calls.Load())
				require.Len(t, recorder.callbacks, 2)
				fin := recorder.callbacks[1]
				assert.Equal(t, http.MethodPost, fin.method)
				assert.Equal(t, "/api/events/commands/cmd-1/fin/", fin.path)
				assert.JSONEq(t, `{"success":true,"result":"unchanged","elapsed_time":0,"exit_code":0}`, fin.body)
			})
		})
	}
}
