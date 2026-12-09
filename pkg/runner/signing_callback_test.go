package runner

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/pool"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/signing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type signingCallback struct {
	method string
	path   string
	body   string
}

type signingCallbackRecorder struct {
	callbacks []signingCallback
}

func (r *signingCallbackRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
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
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	keyServer := newTestKeyServer(t, pub, "test-key")
	defer keyServer.Close()
	keyManager := signing.NewKeyManager(keyServer.URL, 3600, "", nil)
	_, err = keyManager.GetPublicKeyForKID("test-key")
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		shell    string
		mode     string
		signed   bool
		callback string
		body     string
		runs     bool
	}{
		{"monitor failure", "system", "monitor", false, "ack", `{"verification_outcome":"unsigned"}`, true},
		{"file failure", "file", "monitor", false, "reject", `{"reason":"unsigned_command","verification_outcome":"unsigned"}`, false},
		{"internal bypass", "internal", "enforce", false, "ack", `{"verification_outcome":"skipped"}`, true},
		{"verified", "system", "enforce", true, "ack", `{"verification_outcome":"verified"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &protocol.Command{ID: "cmd-1", Shell: tc.shell, Line: "ping"}
			if tc.signed {
				cmd.KeyID = "test-key"
				signCommand(t, cmd, testServerID, priv)
			}
			frame, err := json.Marshal(protocol.Message{Query: protocol.MessageTypeCommand, Command: cmd})
			require.NoError(t, err)

			synctest.Test(t, func(t *testing.T) {
				previousSettings, previousQueue := config.GlobalSettings, scheduler.Rqueue
				t.Cleanup(func() {
					config.GlobalSettings, scheduler.Rqueue = previousSettings, previousQueue
				})
				config.GlobalSettings = config.Settings{HTTPThreads: 1}
				recorder := &signingCallbackRecorder{}
				cm := agent.NewContextManager()
				reporters := scheduler.StartReporters(&scheduler.Session{
					BaseURL: "http://example.test",
					Client:  &http.Client{Transport: recorder},
				}, cm)
				defer func() { require.NoError(t, reporters.Shutdown(time.Second)) }()
				p := pool.NewPool(1, 1)
				defer func() { require.NoError(t, p.Shutdown(time.Second)) }()
				blockWorker, releaseWorker := context.WithCancel(context.Background())
				defer releaseWorker()
				require.NoError(t, p.Submit(blockWorker, func() error {
					<-blockWorker.Done()
					return nil
				}))
				synctest.Wait()

				dispatcher := &cancelTestDispatcher{}
				wc := &WebsocketClient{
					ctxManager: cm, pool: p, dispatcher: dispatcher,
					signingMode: tc.mode, serverID: testServerID, keyManager: keyManager,
				}
				assert.Equal(t, outcomeContinue, wc.commandRequestHandler(frame))
				synctest.Wait()
				require.Len(t, recorder.callbacks, 1)
				callback := recorder.callbacks[0]
				assert.Equal(t, http.MethodPost, callback.method)
				assert.Equal(t, "/api/events/commands/cmd-1/"+tc.callback+"/", callback.path)
				assert.JSONEq(t, tc.body, callback.body)
				assert.Zero(t, dispatcher.calls.Load())

				releaseWorker()
				synctest.Wait()
				if !tc.runs {
					assert.Zero(t, dispatcher.calls.Load())
					assert.Len(t, recorder.callbacks, 1)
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
