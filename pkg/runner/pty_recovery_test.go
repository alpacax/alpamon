//go:build !windows

package runner

// Regression tests for issue #351: repeated Websh reconnects must not deadlock when only one side waits for recovery, and close() must release the connection even when the close handshake fails.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wshServer is a local Websh test double: a WebSocket endpoint plus the pty-channels recovery API, with server-side handles to kill connections.
type wshServer struct {
	ts            *httptest.Server
	mu            sync.Mutex
	conns         []*websocket.Conn
	recoveryPosts atomic.Int32
	received      [][]byte // binary messages read off every accepted conn, in receipt order
	// handle, when set, serves each accepted conn, numbered from 0, in place of recordReads.
	handle func(n int, c *websocket.Conn)
}

func newWshServer(t *testing.T) *wshServer {
	t.Helper()
	return newWshServerWith(t, nil)
}

// newWshServerWith is newWshServer with handle serving each accepted conn; nil keeps recordReads.
func newWshServerWith(t *testing.T, handle func(n int, c *websocket.Conn)) *wshServer {
	t.Helper()
	s := &wshServer{handle: handle}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

	mux := http.NewServeMux()
	mux.HandleFunc("/ws/pty", func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		s.mu.Lock()
		n := len(s.conns)
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		if s.handle != nil {
			s.handle(n, c)
			return
		}
		s.recordReads(c)
	})
	mux.HandleFunc(reconnectPtyWebsocketURL, func(w http.ResponseWriter, r *http.Request) {
		s.recoveryPosts.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"websocket_url": "/ws/pty"}`))
	})

	s.ts = httptest.NewServer(mux)
	t.Cleanup(s.ts.Close)

	prevServerURL := config.GlobalSettings.ServerURL
	config.GlobalSettings.ServerURL = s.ts.URL
	t.Cleanup(func() { config.GlobalSettings.ServerURL = prevServerURL })

	return s
}

func (s *wshServer) wsURL() string {
	return strings.Replace(s.ts.URL, "http", "ws", 1) + "/ws/pty"
}

// recordReads appends every binary message read off c to s.received, in the
// order it arrives, until the read side errors (peer close or killConn).
func (s *wshServer) recordReads(c *websocket.Conn) {
	go func() {
		for {
			_, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.received = append(s.received, append([]byte(nil), msg...))
			s.mu.Unlock()
		}
	}()
}

// receivedMessages returns a snapshot of s.received.
func (s *wshServer) receivedMessages() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.received))
	copy(out, s.received)
	return out
}

// killConn abruptly closes the n-th (0-based) server-side connection, simulating a network drop without a close handshake.
func (s *wshServer) killConn(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		if len(s.conns) > n {
			c := s.conns[n]
			s.mu.Unlock()
			_ = c.UnderlyingConn().Close()
			return
		}
		s.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("server-side connection #%d never appeared", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// newTestPtyClient returns a PtyClient connected to the test server, without a PTY or shell process (WebSocket recovery does not need them).
func newTestPtyClient(t *testing.T, s *wshServer) *PtyClient {
	t.Helper()
	dialer := websocket.Dialer{}
	conn, _, err := dialer.Dial(s.wsURL(), nil)
	require.NoError(t, err)

	return &PtyClient{
		conn:         conn,
		apiSession:   &scheduler.Session{BaseURL: s.ts.URL, Client: s.ts.Client()},
		sessionID:    "test-session",
		wsToPty:      make(chan terminalFrame, channelCapacity),
		ptyToWs:      make(chan []byte, channelCapacity),
		recoveryDone: make(chan struct{}),
		manager:      NewTerminalManager(nil),
	}
}

// awaitRecovery snapshots the channel the next completed recovery closes; call it before dropping the conn or the completion lands on a generation the test never observed. Production waiters snapshot inline in waitForRecovery instead, sharing one recoveryMu critical section with the conn check and the CAS.
func (pc *PtyClient) awaitRecovery() <-chan struct{} {
	pc.recoveryMu.Lock()
	defer pc.recoveryMu.Unlock()
	return pc.recoveryDone
}

func waitRecovered(t *testing.T, done <-chan struct{}, cycle int) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("recovery #%d did not complete: coordinator deadlocked", cycle)
	}
}

// TestPtyRecovery_ReadSideOnly reproduces the issue #351 deadlock: only the read side waits for recovery; before the fix the second reconnect blocked on the stale per-side completion signal.
func TestPtyRecovery_ReadSideOnly(t *testing.T) {
	s := newWshServer(t)
	pc := newTestPtyClient(t, s)
	defer pc.close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	recoveryChan := make(chan struct{}, 1)
	go pc.readFromWebsocket(ctx, cancel, recoveryChan)
	// writeToWebsocket is intentionally not started: nothing consumes a write-side completion signal.
	go pc.runRecoveryLoop(ctx, cancel, recoveryChan)

	for cycle := range 3 {
		done := pc.awaitRecovery()
		s.killConn(t, cycle)
		waitRecovered(t, done, cycle+1)
	}
}

// TestPtyRecovery_WriteSideOnly is the mirror case: only the write side detects errors and waits for recovery.
func TestPtyRecovery_WriteSideOnly(t *testing.T) {
	s := newWshServer(t)
	pc := newTestPtyClient(t, s)
	defer pc.close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	recoveryChan := make(chan struct{}, 1)
	go pc.writeToWebsocket(ctx, cancel, recoveryChan)
	go pc.runRecoveryLoop(ctx, cancel, recoveryChan)

	for cycle := range 3 {
		done := pc.awaitRecovery()
		s.killConn(t, cycle)
		// Keep feeding PTY output until the write side hits the broken connection (the first writes may still land in the OS buffer).
		deadline := time.After(10 * time.Second)
	feed:
		for {
			select {
			case <-done:
				break feed
			case pc.ptyToWs <- []byte("output"):
			case <-deadline:
				t.Fatalf("recovery #%d did not complete: coordinator deadlocked", cycle+1)
			}
		}
	}
}

func TestPtyRecovery_StormNoGoroutineLeak(t *testing.T) {
	s := newWshServer(t)

	pc := newTestPtyClient(t, s)
	// Safety net: an early failure (waitRecovered / recoveryPosts) would skip the explicit
	// close below and leak a reader parked on the live conn. close() is idempotent.
	defer pc.close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Wrap the three loops in a WaitGroup so the leak check can wait on their
	// actual return instead of polling runtime.NumGoroutine() against a tolerance.
	var wg sync.WaitGroup
	recoveryChan := make(chan struct{}, 1)
	wg.Add(3)
	go func() { defer wg.Done(); pc.readFromWebsocket(ctx, cancel, recoveryChan) }()
	go func() { defer wg.Done(); pc.writeToWebsocket(ctx, cancel, recoveryChan) }()
	go func() { defer wg.Done(); pc.runRecoveryLoop(ctx, cancel, recoveryChan) }()

	const cycles = 5
	for cycle := range cycles {
		done := pc.awaitRecovery()
		s.killConn(t, cycle)
		waitRecovered(t, done, cycle+1)
	}

	require.GreaterOrEqual(t, s.recoveryPosts.Load(), int32(cycles), "expected at least %d recovery posts", cycles)

	// close() unblocks the reader still parked on the live conn.
	cancel()
	pc.close()

	// The three loops must all return: any that stays parked is the leak. The
	// timeout is a deadlock detector, not a convergence deadline—wg.Wait()
	// returns the instant they exit, so a generous bound carries no flake risk.
	allExited := make(chan struct{})
	go func() { wg.Wait(); close(allExited) }()
	select {
	case <-allExited:
	case <-time.After(10 * time.Second):
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		t.Fatalf("recovery goroutines did not exit after reconnect storm:\n%s", buf[:n])
	}
}

func TestPtyClose_ClosesConnAfterWriteControlFailure(t *testing.T) {
	s := newWshServer(t)
	conn, tracked := dialTracked(t, s.wsURL())

	pc := &PtyClient{
		conn:      conn,
		sessionID: "close-test",
		manager:   NewTerminalManager(nil),
	}

	tracked.failWrites.Store(true)
	pc.close()

	require.True(t, tracked.closed.Load(), "close() did not close the websocket connection after WriteControl failure")
}

func TestPtyPumpThatPanicsCancelsTheSession(t *testing.T) {
	ptyOut, ptyIn, err := os.Pipe() // stands in for the PTY, so its reader blocks rather than ending the session itself
	require.NoError(t, err)
	t.Cleanup(func() { _ = ptyOut.Close(); _ = ptyIn.Close() })
	pc := &PtyClient{
		ptmx:         ptyOut,
		wsToPty:      make(chan terminalFrame, channelCapacity),
		ptyToWs:      make(chan []byte, channelCapacity),
		recoveryDone: make(chan struct{}),
	}
	logs := captureLogs(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pumps := pc.pumps(ctx, cancel, make(chan struct{}, 1))
	require.Contains(t, pumps, "Websh channel reader")
	pumps["Websh channel reader"] = func() { panic("injected pump panic") }

	goPumps(cancel, pumps)

	waitFor(t, ctx.Done(), "a panicking pump to cancel the Websh session")
	assert.Contains(t, logs.String(), `"goroutine":"Websh channel reader"`)
}
