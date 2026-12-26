//go:build !windows

package terminal

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/cmd/alpamon/command/ftp"
	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMain runs the WebFTP worker when the handler starts this binary as one. It
// first leaves what the worker was given in its home directory.
func TestMain(m *testing.M) {
	if len(os.Args) < 2 || os.Args[1] != "ftp" {
		os.Exit(m.Run())
	}
	home := os.Args[len(os.Args)-1]
	given, err := io.ReadAll(os.Stdin)
	if err == nil {
		all := strings.Join(append(append(os.Args, os.Environ()...), string(given)), "\n")
		err = os.WriteFile(filepath.Join(home, "given"), []byte(all), 0o600)
	}
	if err == nil {
		var writer *os.File
		os.Stdin, writer, err = os.Pipe()
		go func() { _, _ = writer.Write(given); _ = writer.Close() }()
	}
	if err != nil {
		os.Exit(2)
	}
	ftp.FtpCmd.SetArgs(os.Args[2:])
	_ = ftp.FtpCmd.Execute()
	os.Exit(1)
}

func TestTheFtpWorkerNeverGetsTheLease(t *testing.T) {
	type session struct {
		header http.Header
		reply  runner.FtpResult
		closed error
	}
	for name, protected := range map[string]bool{"unprotected": false, "protected": true} {
		t.Run(name, func(t *testing.T) {
			sessions := make(chan session, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				seen := session{header: r.Header.Clone()}
				assert.Equal(t, "/ws/ftp/session-token/", r.URL.Path)
				_ = conn.WriteJSON(runner.FtpContent{Command: runner.Pwd})
				assert.NoError(t, conn.ReadJSON(&seen.reply))
				_ = conn.WriteMessage(websocket.TextMessage, []byte("not a command")) // ends the worker
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, _, seen.closed = conn.ReadMessage()
				sessions <- seen
			}))
			t.Cleanup(server.Close)
			previous, settings := agentlease.Agent, config.GlobalSettings
			t.Cleanup(func() { agentlease.Agent, config.GlobalSettings = previous, settings })
			config.GlobalSettings = config.Settings{ServerURL: server.URL}
			agentlease.Agent = &agentlease.Lease{}
			if protected {
				agentlease.Agent.Protect()
				agentlease.Agent.Install("vector", "id.secret", "1", agentlease.Now().Add(time.Minute))
			}
			home := t.TempDir()
			handler := NewTerminalHandler(common.NewMockCommandExecutor(t), nil, nil)
			handler.demote = func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error) { return nil, nil }
			code, output, err := handler.Execute(t.Context(), "openftp", &common.CommandArgs{
				SessionID: "lease", URL: "ws" + strings.TrimPrefix(server.URL, "http") + "/ws/ftp/session-token/", Username: "member", Groupname: "member", HomeDirectory: home,
			})
			require.NoError(t, err)
			require.Zero(t, code, output)

			var seen session
			select {
			case seen = <-sessions:
			case <-time.After(10 * time.Second):
				t.Fatal("the session did not run")
			}
			assert.True(t, seen.reply.Success)
			assert.Equal(t, 250, seen.reply.Code)
			assert.Contains(t, seen.reply.Data.Message, home)
			assert.True(t, websocket.IsCloseError(seen.closed, websocket.CloseNormalClosure), "%v", seen.closed)
			assert.Equal(t, server.URL, seen.header.Get("Origin"))
			assert.Contains(t, seen.header.Get("User-Agent"), "alpamon")

			data, err := os.ReadFile(filepath.Join(home, "given"))
			require.NoError(t, err)
			given := string(data)
			assert.NotContains(t, given, "id.secret")
			assert.NotContains(t, given, "Alpacon-")
			if protected {
				assert.Equal(t, "id.secret", seen.header.Get(agentlease.LeaseHeader))
				assert.Equal(t, "vector", seen.header.Get(agentlease.FingerprintHeader))
				assert.NotContains(t, given, "session-token", "the worker needs only the stream")
			} else {
				assert.Empty(t, seen.header.Get(agentlease.LeaseHeader))
				var settings map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(data[strings.LastIndex(given, "\n")+1:], &settings))
				assert.NotContains(t, settings, "Header")
			}
			runner.CloseAllActiveFtpWorkers()
		})
	}
}

func TestTheFtpWorkerStartsOnlyUnderTheGrantThatDeliveredIt(t *testing.T) {
	for name, during := range map[string]bool{"before the connection": false, "while it opens": true} {
		t.Run(name, func(t *testing.T) {
			previous, settings := agentlease.Agent, config.GlobalSettings
			t.Cleanup(func() { agentlease.Agent, config.GlobalSettings = previous, settings })
			agentlease.Agent = &agentlease.Lease{}
			agentlease.Agent.Protect()
			connect := func() *agentlease.Grant {
				return agentlease.Agent.Install("vector", "id.secret", "1", agentlease.Now().Add(time.Minute))
			}
			grant := connect()
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				connect() // the agent reconnected
				if conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil); err == nil {
					_, _, _ = conn.ReadMessage()
					_ = conn.Close()
				}
			}))
			t.Cleanup(server.Close)
			config.GlobalSettings = config.Settings{ServerURL: server.URL}
			if !during {
				connect()
			}
			home := t.TempDir()
			handler := NewTerminalHandler(common.NewMockCommandExecutor(t), nil, nil)
			handler.demote = func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error) { return nil, nil }
			code, output, err := handler.Execute(agentlease.WithGrant(t.Context(), grant), "openftp", &common.CommandArgs{
				SessionID: "delivered", URL: "ws" + strings.TrimPrefix(server.URL, "http") + "/ws/ftp/session-token/", Username: "member", Groupname: "member", HomeDirectory: home,
			})
			runner.CloseAllActiveFtpWorkers()
			require.NoError(t, err)
			assert.Equal(t, 1, code)
			assert.Contains(t, output, "ended before")
			assert.Equal(t, during, requests.Load() > 0)
		})
	}
}
