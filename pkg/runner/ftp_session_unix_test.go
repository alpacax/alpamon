//go:build !windows

package runner

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAnFtpSessionEndsOnBothSides ends a session in each way that is not the
// worker's normal exit.
func TestAnFtpSessionEndsOnBothSides(t *testing.T) {
	for name, end := range map[string]func(grant *agentlease.Grant, worker *websocket.Conn){
		"the grant ends":     func(grant *agentlease.Grant, _ *websocket.Conn) { grant.End() },
		"the worker crashes": func(_ *agentlease.Grant, worker *websocket.Conn) { _ = worker.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			url, headers, ended := newHeaderServer(t)
			setServerURL(t, url)
			lease := useLease(t, true)
			grant := lease.Install("vector", "id.secret", agentlease.Now().Add(time.Minute))
			cmd := exec.Command("worker")
			settings, started, err := LeaseFtpWorker(t.Context(), cmd, FtpWorkerConfig{URL: strings.Replace(url, "http", "ws", 1) + "/ftp"}, grant)
			require.NoError(t, err)
			assert.NotEmpty(t, identityHeaders(receive(t, headers, "the session")))
			assert.Empty(t, settings.Header)
			require.Len(t, cmd.ExtraFiles, 1)

			// Stand in for the worker with its own copy of the socket.
			conn, err := net.FileConn(cmd.ExtraFiles[0])
			require.NoError(t, err)
			started(true)
			dialer := websocket.Dialer{NetDialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
			worker, _, err := dialer.DialContext(t.Context(), ftpAgentURL, nil)
			require.NoError(t, err)
			defer func() { _ = worker.Close() }()
			end(grant, worker)
			receive(t, ended, "the end at the server")
			_ = worker.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _, err = worker.ReadMessage()
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "timeout")
		})
	}
}

func TestAnFtpSessionWithoutAWorkerEnds(t *testing.T) {
	url, _, ended := newHeaderServer(t)
	setServerURL(t, url)
	grant := useLease(t, true).Install("vector", "id.secret", agentlease.Now().Add(time.Minute))
	target := FtpWorkerConfig{URL: strings.Replace(url, "http", "ws", 1) + "/ftp"}
	_, started, err := LeaseFtpWorker(t.Context(), exec.Command("worker"), target, grant)
	require.NoError(t, err)
	started(false)
	receive(t, ended, "the end at the server")

	target.URL = "ws://other.example.com/ftp"
	_, _, err = LeaseFtpWorker(context.Background(), exec.Command("worker"), target, grant)
	require.Error(t, err, "another host must not get the lease")
}
