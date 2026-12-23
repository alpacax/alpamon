//go:build !windows

package runner

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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
			grant := lease.Install("vector", "id.secret", "1", agentlease.Now().Add(time.Minute))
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
	grant := useLease(t, true).Install("vector", "id.secret", "1", agentlease.Now().Add(time.Minute))
	target := FtpWorkerConfig{URL: strings.Replace(url, "http", "ws", 1) + "/ftp"}
	_, started, err := LeaseFtpWorker(t.Context(), exec.Command("worker"), target, grant)
	require.NoError(t, err)
	started(false)
	receive(t, ended, "the end at the server")

	target.URL = "ws://other.example.com/ftp"
	_, _, err = LeaseFtpWorker(context.Background(), exec.Command("worker"), target, grant)
	require.Error(t, err, "another host must not get the lease")
}

// leasedWorker opens a session to serve and returns the socket of its worker.
func leasedWorker(t *testing.T, serve func(*websocket.Conn)) net.Conn {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		serve(conn)
	}))
	t.Cleanup(server.Close)
	setServerURL(t, server.URL)
	grant := useLease(t, true).Install("vector", "id.secret", "1", agentlease.Now().Add(time.Minute))
	cmd := exec.Command("worker")
	_, started, err := LeaseFtpWorker(t.Context(), cmd, FtpWorkerConfig{URL: strings.Replace(server.URL, "http", "ws", 1) + "/ftp"}, grant)
	require.NoError(t, err)
	conn, err := net.FileConn(cmd.ExtraFiles[0])
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	started(true)
	return conn
}

func dialAgent(t *testing.T, conn net.Conn) *websocket.Conn {
	t.Helper()
	dialer := websocket.Dialer{NetDialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
	worker, _, err := dialer.DialContext(t.Context(), ftpAgentURL, nil)
	require.NoError(t, err)
	return worker
}

func TestTheFtpHandshakeIsBounded(t *testing.T) {
	conn := leasedWorker(t, func(conn *websocket.Conn) { _ = readUntilError(conn) })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nX-Long: ")
	require.NoError(t, err)
	sent, chunk := 0, make([]byte, 64<<10)
	for i := range chunk {
		chunk[i] = 'a'
	}
	for err == nil && sent < 16<<20 {
		var n int
		n, err = conn.Write(chunk)
		sent += n
	}
	require.Error(t, err, "the agent read %d bytes of one header", sent)
	assert.NotErrorIs(t, err, os.ErrDeadlineExceeded)
}

// A message passes in parts, so its size does not matter to the agent.
func TestTheFtpRelayDoesNotCollectAMessage(t *testing.T) {
	const part = 1 << 20
	read := func(conn *websocket.Conn) error {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, reader, err := conn.NextReader()
		if err == nil {
			_, err = io.CopyN(io.Discard, reader, part/2)
		}
		return err
	}
	// The end of the message is never sent.
	write := func(conn *websocket.Conn) error {
		writer, err := conn.NextWriter(websocket.BinaryMessage)
		if err == nil {
			_, err = writer.Write(make([]byte, part))
		}
		return err
	}
	for name, fromWorker := range map[string]bool{"from the worker": true, "to the worker": false} {
		t.Run(name, func(t *testing.T) {
			result, release := make(chan error, 1), make(chan struct{})
			defer close(release)
			worker := dialAgent(t, leasedWorker(t, func(conn *websocket.Conn) {
				if fromWorker {
					result <- read(conn)
				} else {
					result <- write(conn)
				}
				<-release
			}))
			if fromWorker {
				require.NoError(t, write(worker))
			} else {
				require.NoError(t, read(worker))
			}
			require.NoError(t, <-result)
		})
	}
}

func TestTheFtpRelayKeepsMessagesApart(t *testing.T) {
	worker := dialAgent(t, leasedWorker(t, func(conn *websocket.Conn) {
		for {
			kind, message, err := conn.ReadMessage()
			if err != nil || conn.WriteMessage(kind, message) != nil {
				return
			}
		}
	}))
	for _, size := range []int{0, 1, 4096, 32 << 10, 32<<10 + 1, 3 << 20} {
		for _, kind := range []int{websocket.TextMessage, websocket.BinaryMessage} {
			sent := bytes.Repeat([]byte("x"), size)
			require.NoError(t, worker.WriteMessage(kind, sent))
			_ = worker.SetReadDeadline(time.Now().Add(5 * time.Second))
			got, message, err := worker.ReadMessage()
			require.NoError(t, err)
			assert.Equal(t, kind, got)
			assert.True(t, bytes.Equal(sent, message), "%d bytes came back as %d", size, len(message))
		}
	}
}
