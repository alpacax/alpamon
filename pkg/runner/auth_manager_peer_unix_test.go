//go:build linux || darwin

package runner

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dialAuthSocket returns a client end and the agent end of a real Unix socket,
// so the kernel reports this test process as the peer.
func dialAuthSocket(t *testing.T) (client net.Conn, server net.Conn) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "as") // t.TempDir() overflows sun_path on macOS.
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "auth.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	client, err = net.Dial("unix", filepath.Join(dir, "auth.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	server, err = ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	return client, server
}

func sendCheckUser(t *testing.T, client net.Conn, pid int) {
	t.Helper()
	req, err := json.Marshal(map[string]any{"type": "check_user", "username": "alice", "groupname": "alice", "pid": pid, "ppid": 1})
	require.NoError(t, err)
	_, err = client.Write(req)
	require.NoError(t, err)
}

func TestHandleSudoRequest_AnswersRequestFromTheConnectingProcess(t *testing.T) {
	am := newTestAuthManager()
	am.peerCreds = peerCredentials
	client, server := dialAuthSocket(t)
	sendCheckUser(t, client, os.Getpid())

	am.handleSudoRequest(server)

	body, err := io.ReadAll(client)
	require.NoError(t, err)
	var resp IsAlpconResponse
	require.NoError(t, json.Unmarshal(body, &resp))
	assert.Equal(t, "is_alpacon_response", resp.Type)
}

func TestHandleSudoRequest_DeniesConnectionWhenPeerCheckIsNotConfigured(t *testing.T) {
	am := NewEmptyAuthManager()
	client, server := dialAuthSocket(t)
	sendCheckUser(t, client, os.Getpid())

	am.handleSudoRequest(server)

	assertDeniedBeforeReadingRequest(t, client)
}

func assertDeniedBeforeReadingRequest(t *testing.T, client net.Conn) {
	t.Helper()
	body, err := io.ReadAll(client)
	if err != nil {
		require.ErrorIs(t, err, syscall.ECONNRESET) // Linux resets a socket closed with its request still unread.
	}
	assertAuthDenial(t, body)
}

func assertDeniedAfterReadingRequest(t *testing.T, client net.Conn) {
	t.Helper()
	body, err := io.ReadAll(client)
	require.NoError(t, err) // Nothing was left unread, so the close cannot reset the socket.
	assertAuthDenial(t, body)
}

func TestHandleSudoRequest_DeniesConnectionFromPeerThatIsNeitherRootNorAgentUser(t *testing.T) {
	am := newTestAuthManager()
	am.peerCreds = func(net.Conn) (peerCred, error) {
		return peerCred{uid: os.Geteuid() + 1}, nil
	}
	client, server := dialAuthSocket(t)
	sendCheckUser(t, client, os.Getpid())

	am.handleSudoRequest(server)

	assertDeniedBeforeReadingRequest(t, client)
}

func TestHandleSudoRequest_DeniesConnectionWhenPeerCredentialsCannotBeRead(t *testing.T) {
	am := newTestAuthManager()
	am.peerCreds = func(net.Conn) (peerCred, error) {
		return peerCred{}, errors.New("no credentials")
	}
	client, server := dialAuthSocket(t)
	sendCheckUser(t, client, os.Getpid())

	am.handleSudoRequest(server)

	assertDeniedBeforeReadingRequest(t, client)
}

func TestHandleSudoRequest_DeniesRequestClaimingAnotherPID(t *testing.T) {
	am := newTestAuthManager()
	am.peerCreds = peerCredentials
	client, server := dialAuthSocket(t)
	sendCheckUser(t, client, os.Getpid()+1)

	am.handleSudoRequest(server)

	assertDeniedAfterReadingRequest(t, client)
}

func TestHandleSudoRequest_DeniesRequestWithoutPID(t *testing.T) {
	am := newTestAuthManager()
	am.peerCreds = peerCredentials
	client, server := dialAuthSocket(t)
	_, err := client.Write([]byte(`{"type":"check_user","username":"alice"}`))
	require.NoError(t, err)

	am.handleSudoRequest(server)

	assertDeniedAfterReadingRequest(t, client)
}

func TestPeerCredentials_ReportsThisProcess(t *testing.T) {
	_, server := dialAuthSocket(t)

	peer, err := peerCredentials(server)

	require.NoError(t, err)
	assert.False(t, peer.skipPIDCheck)
	assert.Equal(t, os.Getpid(), peer.pid)
	assert.Equal(t, os.Geteuid(), peer.uid)
}

func TestMalformedCheckFromConnectingProcessReceivesDenial(t *testing.T) {
	am := newTestAuthManager()
	am.peerCreds = peerCredentials
	client, server := dialAuthSocket(t)
	frame, err := json.Marshal(map[string]any{"type": "check_user", "pid": os.Getpid(), "ppid": "invalid"})
	require.NoError(t, err)
	_, err = client.Write(frame)
	require.NoError(t, err)
	am.handleSudoRequest(server)
	data, err := io.ReadAll(client)
	require.NoError(t, err)
	assertAuthDenial(t, data)
}
