//go:build linux

package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/alpacax/alpamon/v2/pkg/authstate"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
		boundListener := sync.OnceFunc(func() { close(bound) })
		persist := make(chan struct{})
		go func() {
			done <- am.serveAuthSocket(context.Background(), path, func() error {
				boundListener()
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

func TestMarkerRetryServesDuringSync(t *testing.T) {
	path := shortAuthSocketPath(t)
	am := newTestAuthManager()
	am.authReady = make(chan struct{})
	done := make(chan error, 1)
	started := make(chan struct{})
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	attempts := 0
	go func() {
		done <- am.serveAuthSocket(t.Context(), path, func() error {
			attempts++
			if attempts == 1 {
				close(started)
				<-resume
				return errors.New("temporary marker sync failure")
			}
			return nil
		})
	}()
	<-started
	t.Cleanup(func() { release(); am.Stop(); require.NoError(t, <-done) })
	conn, err := net.Dial("unix", path)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
	sendCheckUser(t, conn, os.Getpid())
	var response IsAlpconResponse
	require.NoError(t, json.NewDecoder(conn).Decode(&response))
	assert.Equal(t, "is_alpacon_response", response.Type)
	release()
	select {
	case <-am.AuthReady():
	case <-time.After(5 * time.Second):
		t.Fatal("listener never retried the marker")
	}
	assert.Equal(t, 2, attempts)
}

func TestStopDuringMarkerSync(t *testing.T) {
	path := shortAuthSocketPath(t)
	am := newTestAuthManager()
	am.authReady = make(chan struct{})
	done := make(chan error, 1)
	started := make(chan struct{})
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	go func() {
		done <- am.serveAuthSocket(context.Background(), path, func() error {
			close(started)
			<-resume
			return nil
		})
	}()
	<-started
	stopped := make(chan struct{})
	go func() { am.Stop(); close(stopped) }()
	finish := sync.OnceFunc(func() { release(); <-stopped; require.NoError(t, <-done) })
	t.Cleanup(finish)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("Stop waited for marker I/O")
	}
	_, err := net.Dial("unix", path)
	require.ErrorIs(t, err, syscall.ECONNREFUSED)
	unlock, lockErr := authstate.LockListenerDir(filepath.Dir(path))
	if lockErr == nil {
		unlock()
		t.Fatal("cleanup acquired the directory during marker I/O")
	}
	finish()
	unlock, lockErr = authstate.LockListenerDir(filepath.Dir(path))
	require.NoError(t, lockErr)
	defer unlock()
	select {
	case <-am.AuthReady():
		t.Fatal("stopped listener reported readiness")
	default:
	}
}

type listenerWaitContext struct {
	context.Context
	waiting func()
}

func (c listenerWaitContext) Done() <-chan struct{} {
	c.waiting()
	return c.Context.Done()
}

func TestAuthListenerDirectoryContention(t *testing.T) {
	for _, action := range []string{"release", "cancel"} {
		t.Run(action, func(t *testing.T) {
			path := shortAuthSocketPath(t)
			unlock, err := authstate.LockListenerDir(filepath.Dir(path))
			require.NoError(t, err)
			release := sync.OnceFunc(unlock)
			defer release()
			am := newTestAuthManager()
			am.authReady = make(chan struct{})
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			waiting := make(chan struct{})
			ctx := listenerWaitContext{parent, sync.OnceFunc(func() { close(waiting) })}
			done := make(chan error, 1)
			go func() { done <- am.serveAuthSocket(ctx, path, func() error { return nil }) }()
			select {
			case <-waiting:
			case err := <-done:
				t.Fatalf("listener exited before lock release: %v", err)
			case <-time.After(3 * time.Second):
				t.Fatal("listener did not wait for the lock")
			}
			if action == "cancel" {
				cancel()
				select {
				case err := <-done:
					require.ErrorIs(t, err, context.Canceled)
				case <-time.After(time.Second):
					t.Fatal("listener did not stop waiting")
				}
				_, err = os.Lstat(path)
				require.ErrorIs(t, err, os.ErrNotExist)
				return
			}
			release()
			select {
			case <-am.AuthReady():
			case err := <-done:
				t.Fatalf("listener exited after lock release: %v", err)
			case <-time.After(3 * time.Second):
				t.Fatal("listener did not become ready")
			}
			t.Cleanup(func() { am.Stop(); require.NoError(t, <-done) })
			conn, err := net.Dial("unix", path)
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
			sendCheckUser(t, conn, os.Getpid())
			var resp IsAlpconResponse
			require.NoError(t, json.NewDecoder(conn).Decode(&resp))
			assert.Equal(t, "is_alpacon_response", resp.Type)
		})
	}
}

func TestAuthListenerDirectoryError(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "linked")
	require.NoError(t, os.Symlink(dir, link))
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := newTestAuthManager().serveAuthSocket(ctx, filepath.Join(link, "a.sock"), func() error { return nil })
	require.ErrorIs(t, err, syscall.ENOTDIR)
}

func TestAuthListenerLogsFirstWait(t *testing.T) {
	dir := t.TempDir()
	unlock, err := authstate.LockListenerDir(dir)
	require.NoError(t, err)
	defer unlock()
	var output bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&output)
	defer func() { log.Logger = previous }()
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	waits := 0
	ctx := listenerWaitContext{parent, func() {
		waits++
		if waits == 2 {
			cancel()
		}
	}}
	_, err = waitForAuthListenerDir(ctx, dir)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, strings.Count(output.String(), "Waiting for auth listener directory lock"))
}
