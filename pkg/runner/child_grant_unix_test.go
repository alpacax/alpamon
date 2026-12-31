//go:build !windows

package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useLease replaces the lease of the process for one test.
func useLease(t *testing.T, protected bool) *agentlease.Lease {
	t.Helper()
	previous := agentlease.Agent
	lease := &agentlease.Lease{}
	if protected {
		lease.Protect()
	}
	agentlease.Agent = lease
	t.Cleanup(func() { agentlease.Agent = previous })
	return lease
}

// newHeaderServer upgrades every request and reports its header, then the end
// of its connection.
func newHeaderServer(t *testing.T) (url string, headers <-chan http.Header, ended <-chan struct{}) {
	t.Helper()
	seen, closed := make(chan http.Header, 8), make(chan struct{}, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = readUntilError(conn)
		closed <- struct{}{}
	}))
	t.Cleanup(server.Close)
	return server.URL, seen, closed
}

func receive[T any](t *testing.T, from <-chan T, what string) (value T) {
	t.Helper()
	select {
	case value = <-from:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
	return value
}

func identityHeaders(header http.Header) (names []string) {
	for name := range header {
		if strings.HasPrefix(name, "Alpacon-") {
			names = append(names, name)
		}
	}
	return names
}

func TestConnectionsCarryTheLeaseOnlyWhenProtected(t *testing.T) {
	url, headers, ended := newHeaderServer(t)
	setServerURL(t, url)
	socketURL := strings.Replace(url, "http", "ws", 1)
	useControlWSPath(t, socketURL+"/control")

	for name, open := range map[string]func(t *testing.T){
		"control": func(t *testing.T) {
			client := NewControlClient()
			startControlRunForever(t, client)
		},
		"tunnel": func(t *testing.T) {
			require.NoError(t, registeredTunnel(t, "lease", func() error { return nil }).Open(t.Context()))
		},
		"terminal": func(t *testing.T) {
			client := NewPtyClient(protocol.CommandData{
				SessionID: "lease", URL: socketURL, Shell: "/bin/sh", Rows: 24, Cols: 80,
			}, &scheduler.Session{BaseURL: url, Client: &http.Client{}}, NewTerminalManager(nil))
			registry := &WebsocketClient{}
			ctx, open := registry.cancellations.register(context.Background(), "open")
			client.TrackCommand(context.WithValue(ctx, cancellationRegistryKey{}, &registry.cancellations), "open")
			registry.cancellations.finish("open", open)
			done := make(chan struct{})
			go func() { defer close(done); client.RunPtyBackground() }()
			t.Cleanup(func() {
				registry.cancellations.cancel("open")
				select {
				case <-done:
				case <-time.After(15 * time.Second): // an interactive shell ignores TERM and is killed after 5 s
					t.Error("the terminal did not end")
				}
			})
		},
	} {
		t.Run(name+" unprotected", func(t *testing.T) {
			useLease(t, false)
			open(t)
			assert.Empty(t, identityHeaders(receive(t, headers, "the request")))
		})
		for len(ended) > 0 {
			<-ended
		}
		t.Run(name+" protected", func(t *testing.T) {
			lease := useLease(t, true)
			grant := lease.Install("vector", "id.secret", "1", agentlease.Now().Add(time.Minute))
			open(t)
			header := receive(t, headers, "the request")
			assert.Equal(t, "vector", header.Get(agentlease.FingerprintHeader))
			assert.Equal(t, "id.secret", header.Get(agentlease.LeaseHeader))
			assert.Len(t, identityHeaders(header), 2)
			for len(ended) > 0 {
				<-ended
			}
			grant.End()
			receive(t, ended, "the connection to end with its grant")
		})
	}
}

func TestATerminalReturnsUnderTheNextGrant(t *testing.T) {
	server := newWshServer(t)
	lease := useLease(t, true)
	first := lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
	client := newTestPtyClient(t, server)
	defer client.close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client.TrackCommand(agentlease.WithGrant(ctx, first), "open") // which later connections do not need
	closeWithGrant(ctx, first, client.conn)
	recovery := make(chan struct{}, 1)
	go client.readFromWebsocket(ctx, cancel, recovery)
	go client.runRecoveryLoop(ctx, cancel, recovery)

	done := client.awaitRecovery()
	first.End()
	select {
	case <-done:
		t.Fatal("the terminal reconnected without a grant")
	case <-time.After(200 * time.Millisecond):
	}
	assert.Zero(t, server.recoveryPosts.Load())
	second := lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
	waitRecovered(t, done, 1)

	done = client.awaitRecovery()
	second.End()
	lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
	waitRecovered(t, done, 2)
}

// What a command opens belongs to the connection that delivered the command, even
// when another connection is there by the time it opens.
func TestAConnectionOpensUnderTheGrantThatDeliveredIt(t *testing.T) {
	for name, open := range map[string]func(ctx context.Context, t *testing.T, url string) (started bool){
		"terminal": func(ctx context.Context, t *testing.T, url string) bool {
			client := NewPtyClient(protocol.CommandData{SessionID: "delivered", URL: url, Shell: "/bin/sh", Rows: 24, Cols: 80},
				&scheduler.Session{BaseURL: url, Client: &http.Client{}}, NewTerminalManager(nil))
			client.TrackCommand(ctx, "open")
			defer client.close()
			return client.initializePtySession(t.Context()) == nil
		},
		"tunnel": func(ctx context.Context, t *testing.T, _ string) bool {
			return registeredTunnel(t, "delivered", func() error { return nil }).Open(ctx) == nil
		},
	} {
		for when, during := range map[string]bool{"before the connection": false, "while it opens": true} {
			t.Run(name+" "+when, func(t *testing.T) {
				lease := useLease(t, true)
				replace := func() { admitted(lease, connectionB, "1") }
				var requests atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					if during {
						replace()
					}
					conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil)
					if err == nil {
						_ = readUntilError(conn)
						_ = conn.Close()
					}
				}))
				t.Cleanup(server.Close)
				setServerURL(t, server.URL)
				grant := admitted(lease, connectionA, "1")
				if !during {
					replace()
				}
				started := open(agentlease.WithGrant(t.Context(), grant), t, strings.Replace(server.URL, "http", "ws", 1))
				assert.False(t, started)
				assert.Equal(t, during, requests.Load() > 0)
			})
		}
	}
}

func TestAShellDoesNotStartWhenItsConnectionEndedMeanwhile(t *testing.T) {
	previous := prepareTerminalGroup
	t.Cleanup(func() { prepareTerminalGroup = previous })
	for name, replaced := range map[string]bool{"still connected": false, "replaced": true} {
		t.Run(name, func(t *testing.T) {
			lease := useLease(t, true)
			grant := admitted(lease, connectionA, "1")
			prepareTerminalGroup = func(ctx context.Context) (context.Context, string, func()) {
				if replaced {
					grant.End()
					admitted(lease, connectionB, "1")
				}
				return ctx, "", func() {}
			}
			server := newWshServerWith(t, func(_ int, conn *websocket.Conn) { _ = readUntilError(conn) })
			client := NewPtyClient(protocol.CommandData{SessionID: "prepared", URL: server.wsURL(), Shell: "/bin/sh", Rows: 24, Cols: 80},
				&scheduler.Session{BaseURL: server.ts.URL, Client: &http.Client{}}, NewTerminalManager(NewEmptyAuthManager()))
			client.TrackCommand(agentlease.WithGrant(t.Context(), grant), "open")
			t.Cleanup(client.close)
			err := client.initializePtySession(t.Context())
			if !replaced {
				require.NoError(t, err)
				assert.NotNil(t, client.cmd.Process)
				return
			}
			assert.ErrorIs(t, err, errGrantEnded)
			assert.Nil(t, client.cmd.Process)
			assert.Nil(t, client.ptmx)
			assert.Empty(t, client.manager.terminals)
		})
	}
}

func TestAnFtpWorkerEndsWithItsGrant(t *testing.T) {
	lease := useLease(t, true)
	grant := lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
	cmd := exec.CommandContext(t.Context(), "sleep", "60")
	require.NoError(t, cmd.Start())
	done := RegisterFtpWorker("grant", cmd)
	forget := StopFtpWorkerWithGrant(grant, "grant", cmd)
	go func() {
		_ = cmd.Wait()
		forget()
		close(done)
		UnregisterFtpWorker("grant", cmd)
	}()
	grant.End()
	receive(t, done, "the worker to stop")
}
