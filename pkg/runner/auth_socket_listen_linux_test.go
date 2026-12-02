//go:build linux

package runner

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func shortAuthSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "as")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
	return filepath.Join(dir, "a.sock")
}

func assertAuthListenerAccepts(t *testing.T, listener net.Listener, path string) {
	t.Helper()
	t.Cleanup(func() { assert.NoError(t, listener.Close()) })
	info, err := os.Lstat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	client, err := net.Dial("unix", path)
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	server, err := listener.Accept()
	require.NoError(t, err)
	assert.NoError(t, server.Close())
}

func TestListenUnixLabeledDisabled(t *testing.T) {
	path := shortAuthSocketPath(t)
	writes := 0
	listener, err := listenUnixLabeled(path, sockcreateLabeler{
		enabled: func() bool { return false },
		write: func(string) error {
			writes++
			return nil
		},
	})
	require.NoError(t, err)
	assert.Equal(t, 0, writes)
	assertAuthListenerAccepts(t, listener, path)
}

func TestListenUnixLabeledSuccess(t *testing.T) {
	path := shortAuthSocketPath(t)
	var writes []string
	var tids []int
	listener, err := listenUnixLabeled(path, sockcreateLabeler{
		enabled: func() bool { return true },
		write: func(context string) error {
			writes = append(writes, context)
			tids = append(tids, unix.Gettid())
			return nil
		},
		listen: privateListen,
	})
	require.NoError(t, err)
	assert.Equal(t, []string{authSocketContext, ""}, writes)
	require.Len(t, tids, 2)
	assert.Equal(t, tids[0], tids[1])
	assertAuthListenerAccepts(t, listener, path)
}

func TestListenUnixLabeledSetFails(t *testing.T) {
	path := shortAuthSocketPath(t)
	var writes []string
	listener, err := listenUnixLabeled(path, sockcreateLabeler{
		enabled: func() bool { return true },
		write: func(context string) error {
			writes = append(writes, context)
			return syscall.EINVAL
		},
		listen: privateListen,
	})
	require.NoError(t, err)
	assert.Equal(t, []string{authSocketContext}, writes)
	assertAuthListenerAccepts(t, listener, path)
}

func TestListenUnixLabeledClearFails(t *testing.T) {
	path := shortAuthSocketPath(t)
	var writes []string
	listener, err := listenUnixLabeled(path, sockcreateLabeler{
		enabled: func() bool { return true },
		write: func(context string) error {
			writes = append(writes, context)
			if context == "" {
				return syscall.EACCES
			}
			return nil
		},
		listen: privateListen,
	})
	require.NoError(t, err)
	assert.Equal(t, []string{authSocketContext, ""}, writes)
	assertAuthListenerAccepts(t, listener, path)
}

func TestListenUnixLabeledListenFails(t *testing.T) {
	path := shortAuthSocketPath(t)
	var writes []string
	created := make(chan error, 1)
	listener, err := listenUnixLabeled(path, sockcreateLabeler{
		enabled: func() bool { return true },
		write: func(context string) error {
			writes = append(writes, context)
			return nil
		},
		listen: func(_, address string) (net.Listener, error) {
			created <- leaveSocketAt(address)
			return nil, errors.New("labeled listen failed")
		},
	})
	require.NoError(t, <-created)
	require.ErrorContains(t, err, "labeled listen failed")
	assert.Nil(t, listener)
	assert.Equal(t, []string{authSocketContext, ""}, writes)
	_, err = net.Dial("unix", path)
	assert.ErrorIs(t, err, syscall.ECONNREFUSED)
}

// leaveSocketAt closes a listener on path without unlinking it, as a failed listen can.
func leaveSocketAt(path string) error {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	ln.SetUnlinkOnClose(false)
	return ln.Close()
}

func TestListenUnixLabeledFallsBackWhenLabelingPanics(t *testing.T) {
	path := shortAuthSocketPath(t)

	listener, err := listenUnixLabeled(path, sockcreateLabeler{
		enabled: func() bool { return true },
		write:   func(string) error { panic("labeling panicked") },
		listen:  privateListen,
	})

	require.NoError(t, err)
	assertAuthListenerAccepts(t, listener, path)
}

func TestListenUnixLabeledClosesTheLabeledListenerWhenClearingPanics(t *testing.T) {
	path := shortAuthSocketPath(t)
	var labeled net.Listener

	listener, err := listenUnixLabeled(path, sockcreateLabeler{
		enabled: func() bool { return true },
		write: func(context string) error {
			if context == "" {
				panic("clearing the label panicked")
			}
			return nil
		},
		listen: func(network, address string) (net.Listener, error) {
			l, err := privateListen(network, address)
			labeled = l
			return l, err
		},
	})

	require.NoError(t, err)
	require.NotNil(t, labeled)
	_, acceptErr := labeled.Accept()
	assert.ErrorIs(t, acceptErr, net.ErrClosed, "the labeled listener must not leak")
	assertAuthListenerAccepts(t, listener, path)
}

// PAM 1.3.3 alpacon_approval.c:349–364 distinguishes a missing socket from
// every other connect error, including refusal.
func replayPAM133ConnectError(err error, failOpen bool) pamReplayResult {
	if errors.Is(err, syscall.ENOENT) || failOpen {
		return pamReplayAllow
	}
	return pamReplayDeny
}

func TestAuthSocketPathRemainsThroughShutdownReadGrace(t *testing.T) {
	path := shortAuthSocketPath(t)
	listener, err := listenAuthSocket(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	am := newTestAuthManager()
	am.listener = listener
	peer, agent := net.Pipe()
	t.Cleanup(func() {
		_ = peer.Close()
		_ = agent.Close()
	})
	am.trackAuthSocket(agent)
	stopped := make(chan struct{})
	listenerClosed := make(chan struct{})
	am.cancel = func() { close(listenerClosed) }
	go func() { am.Stop(); close(stopped) }()
	// Stop invokes cancel after Close has returned, including its path cleanup.
	<-listenerClosed
	_, err = os.Lstat(path)
	assert.NoError(t, err, "retain the socket path while an accepted request is incomplete")
	refused, err := net.Dial("unix", path)
	if refused != nil {
		_ = refused.Close()
	}
	assert.ErrorIs(t, err, syscall.ECONNREFUSED)
	assert.Equal(t, pamReplayDeny, replayPAM133ConnectError(err, false))
	assert.Equal(t, pamReplayAllow, replayPAM133ConnectError(err, true))

	am.untrackAuthSocket(agent)
	<-stopped
	_, err = net.Dial("unix", path)
	assert.ErrorIs(t, err, syscall.ECONNREFUSED)
	assert.Equal(t, pamReplayDeny, replayPAM133ConnectError(err, false))
}

func TestAuthReadyRequiresBoundListenerAndDurableMarker(t *testing.T) {
	for _, fail := range []bool{false, true} {
		path := shortAuthSocketPath(t)
		am := newTestAuthManager()
		am.authReady = make(chan struct{})
		done := make(chan error, 1)
		bound := make(chan struct{})
		persist := make(chan struct{})
		go func() {
			done <- am.serveAuthSocket(context.Background(), path, func() error {
				close(bound)
				<-persist
				if fail {
					return errors.New("marker sync failed")
				}
				return nil
			})
		}()
		<-bound
		conn, err := net.Dial("unix", path)
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()
		select {
		case <-am.AuthReady():
			t.Fatal("published readiness before marker sync")
		default:
		}
		close(persist)
		require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
		sendCheckUser(t, conn, os.Getpid())
		var reply IsAlpconResponse
		require.NoError(t, json.NewDecoder(conn).Decode(&reply))
		assert.Equal(t, "is_alpacon_response", reply.Type)
		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.NotZero(t, info.Mode()&os.ModeSocket)
		live, err := net.Dial("unix", path)
		require.NoError(t, err)
		require.NoError(t, live.Close())
		if fail {
			select {
			case <-am.AuthReady():
				t.Fatal("published readiness after sync failure")
			default:
			}
		} else {
			<-am.AuthReady()
		}
		am.Stop()
		require.NoError(t, <-done)
	}
}
