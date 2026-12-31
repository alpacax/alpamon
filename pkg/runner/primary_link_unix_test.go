//go:build !windows

package runner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestACommandEndsWithTheConnectionThatDeliveredIt(t *testing.T) {
	dispatcher := &cancelTestDispatcher{}
	lease := useLease(t, true)
	delivered := admitted(lease, connectionA, "1")
	client := newBoundClient(t, delivered, &memJournal{}, dispatcher)
	release := make(chan struct{})
	require.NoError(t, client.pool.Submit(t.Context(), func() error { <-release; return nil }))
	client.command("queued", "1", connectionA)
	next := admitted(lease, connectionB, "1") // the agent reconnected while the command waited
	require.False(t, delivered.Live())
	close(release)
	report := receiveCancelReport(t, client.reports)
	assert.Equal(t, false, report["success"])
	assert.Zero(t, dispatcher.calls.Load())

	// The next connection is already there when the command gets its turn.
	client.commandRequestHandler([]byte(`{"query":"quit"}`))
	client.command("late", "1", connectionA)
	report = receiveCancelReport(t, client.reports)
	assert.Equal(t, false, report["success"])
	assert.Zero(t, dispatcher.calls.Load())

	client.deliveredUnder = next
	client.command("live", "1", connectionB)
	report = receiveCancelReport(t, client.reports)
	assert.Equal(t, true, report["success"])
	assert.EqualValues(t, 1, dispatcher.calls.Load())
}

// The server sends a cancel once. It counts when it was read in time, even if its
// connection ends before its turn. One that is meant for another connection never does.
func TestACancelOutlivesItsConnection(t *testing.T) {
	lease := useLease(t, true)
	delivered := admitted(lease, connectionA, "1")
	dispatcher := &cancelTestDispatcher{started: make(chan struct{}), block: true}
	client := newBoundClient(t, delivered, &memJournal{}, dispatcher)
	cancel := func(id string, target [2]any) {
		client.commandRequestHandler(meantFor(t, []byte(`{"query":"cancel","command":{"id":"`+id+`"}}`), "command", target[0], target[1]))
	}
	client.command("running", "1", connectionA)
	receive(t, dispatcher.started, "the start")
	for _, ended := range []bool{false, true} {
		if ended {
			admitted(lease, connectionB, "1")
		}
		require.Equal(t, ended, !delivered.Live())
		for name, target := range wrongTargets {
			cancel("running", target)
			cancel("next", target)
			assert.False(t, client.cancellations.wasCancelled("running"), name)
		}
	}
	assert.Equal(t, []string{"/api/events/commands/running/ack/"}, client.sent(), "the command still runs")

	cancel("running", [2]any{"1", connectionA})
	assert.Equal(t, true, receiveCancelReport(t, client.reports)["cancelled"])
	cancel("late", [2]any{"1", connectionA})
	assert.True(t, client.cancellations.wasCancelled("late"))
	assert.False(t, client.cancellations.wasCancelled("next"))
}

// fakeLink records what the client asks of its link.
type fakeLink struct {
	mu    sync.Mutex
	calls []string
	grant *agentlease.Grant // of every connection
}

func (l *fakeLink) note(call string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, call)
}

func (l *fakeLink) Dial(ctx context.Context, url string, header http.Header, dial DialFunc) (*websocket.Conn, error) {
	l.note("dial")
	return dial(ctx, url, header)
}

func (l *fakeLink) Receive(_ context.Context, _ *websocket.Conn, message []byte) (*agentlease.Grant, error) {
	l.note("receive " + string(message))
	if string(message) == "end" {
		return nil, errors.New("ended")
	}
	if string(message) == "identity" {
		return nil, nil
	}
	return l.grant, nil
}

func (l *fakeLink) Send(conn *websocket.Conn, data any) error {
	l.note("send")
	return conn.WriteJSON(data)
}

func (l *fakeLink) Retire(conn *websocket.Conn, _ bool) {
	l.note("retire")
	_ = conn.Close()
}

func (l *fakeLink) Stop() { l.note("stop") }

func TestTheLinkOwnsTheConnection(t *testing.T) {
	second := make(chan struct{})
	reads := make(chan string, 4)
	useWSPath(t, newKeepaliveServer(t, func(n int, conn *websocket.Conn) {
		if n == 0 {
			for _, message := range []string{"identity", "work", "end"} {
				_ = conn.WriteMessage(websocket.TextMessage, []byte(message))
			}
		} else {
			close(second)
		}
		for {
			_, message, err := conn.ReadMessage()
			if err != nil {
				return
			}
			reads <- string(message)
		}
	}))
	shrinkKeepalive(t, time.Minute, time.Minute, time.Millisecond)
	link := &fakeLink{grant: useLease(t, true).Install("", "", "1", agentlease.Now().Add(time.Minute))}
	client := &WebsocketClient{connectBackoff: newAuthBackoff(time.Millisecond, time.Millisecond)}
	client.SetPrimaryLink(link)
	authenticated := make(chan struct{}, 4)
	client.SetOnAuthenticated(func() { authenticated <- struct{}{} })
	work := make(chan string, 4)
	stop := startReadLoop(t, client, func(ctx context.Context) {
		client.Serve(ctx, func(message []byte) bool {
			work <- string(message)
			return false
		})
	})
	receive(t, second, "the second connection")
	receive(t, authenticated, "the first admission")
	receive(t, authenticated, "the second admission, without waiting for a message")
	require.NoError(t, client.WriteJSON("pong"))
	assert.Equal(t, "\"pong\"\n", receive(t, reads, "the message"))
	stop()
	assert.Equal(t, []string{"work"}, []string{<-work})
	assert.Empty(t, work)
	link.mu.Lock()
	defer link.mu.Unlock()
	assert.Equal(t, []string{"dial", "receive identity", "receive work", "receive end"}, link.calls[:4])
	assert.Equal(t, "stop", link.calls[len(link.calls)-2])
	assert.Contains(t, link.calls, "send")
}

func TestAQueuedMessageStaysWithItsConnection(t *testing.T) {
	useWSPath(t, newKeepaliveServer(t, func(n int, conn *websocket.Conn) {
		if n == 0 {
			for _, message := range []string{"slow", "reconnect", "after"} {
				_ = conn.WriteMessage(websocket.TextMessage, []byte(message))
			}
		}
		_ = readUntilError(conn)
	}))
	shrinkKeepalive(t, time.Minute, time.Minute, time.Millisecond)
	link := &fakeLink{grant: useLease(t, true).Install("", "", "1", agentlease.Now().Add(time.Minute))}
	client := &WebsocketClient{connectBackoff: newAuthBackoff(time.Hour, time.Hour)} // a reconnect that is not asked for waits
	client.SetPrimaryLink(link)
	authenticated := make(chan struct{}, 4)
	client.SetOnAuthenticated(func() { authenticated <- struct{}{} })
	release := make(chan struct{})
	handled := make(chan string, 4)
	stop := startReadLoop(t, client, func(ctx context.Context) {
		client.Serve(ctx, func(message []byte) bool {
			if string(message) == "slow" {
				<-release
			}
			assert.Same(t, link.grant, client.deliveredUnder)
			handled <- string(message)
			return string(message) == "reconnect"
		})
	})
	receive(t, authenticated, "the first admission")
	require.Eventually(t, func() bool {
		link.mu.Lock()
		defer link.mu.Unlock()
		return slices.Contains(link.calls, "receive after")
	}, 5*time.Second, time.Millisecond, "a slow message kept the client from reading")
	close(release)
	for _, want := range []string{"slow", "reconnect", "after"} {
		assert.Equal(t, want, receive(t, handled, want))
	}
	receive(t, authenticated, "the connection that a message asked for")
	stop()
}

// The server sends a cancel once, so a message that was read counts even when its
// grant ends before there is room for it.
func TestAMessageThatWasReadIsHandled(t *testing.T) {
	for name, fill := range map[string]int{"with room": 0, "in a full queue": deliveryQueueSize} {
		t.Run(name, func(t *testing.T) {
			useWSPath(t, newKeepaliveServer(t, func(_ int, conn *websocket.Conn) {
				for i := range fill + 1 {
					_ = conn.WriteMessage(websocket.TextMessage, fmt.Appendf(nil, "work %d", i))
				}
				for i := range 20 {
					_ = conn.WriteMessage(websocket.TextMessage, fmt.Appendf(nil, "cancel %d", i))
				}
				_ = readUntilError(conn)
			}))
			shrinkKeepalive(t, time.Minute, time.Minute, time.Millisecond)
			link := &fakeLink{grant: useLease(t, true).Install("", "", "1", agentlease.Now().Add(time.Minute))}
			client := &WebsocketClient{connectBackoff: newAuthBackoff(time.Hour, time.Hour)}
			client.SetPrimaryLink(link)
			release := make(chan struct{})
			handled := make(chan string, fill+21)
			if fill == 0 {
				link.grant.End()
			}
			stop := startReadLoop(t, client, func(ctx context.Context) {
				client.Serve(ctx, func(message []byte) bool {
					if string(message) == "work 0" {
						<-release
					}
					handled <- string(message)
					return false
				})
			})
			require.Eventually(t, func() bool {
				link.mu.Lock()
				defer link.mu.Unlock()
				return slices.Contains(link.calls, "receive cancel 0")
			}, 5*time.Second, time.Millisecond)
			link.grant.End()
			close(release)
			got := map[string]bool{}
			for range fill + 21 {
				got[receive(t, handled, "a message")] = true
			}
			assert.Len(t, got, fill+21)
			stop()
		})
	}
}

func TestAnUnprotectedClientHandlesEveryMessageItself(t *testing.T) {
	useLease(t, false)
	header := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header <- r.Header.Clone()
		conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"query":"identity.overlap_challenge","data":{}}`))
		_ = readUntilError(conn)
	}))
	t.Cleanup(server.Close)
	setServerURL(t, server.URL)
	useWSPath(t, strings.Replace(server.URL, "http", "ws", 1))
	client := NewWebsocketClient(nil, nil, nil)
	messages := make(chan string, 1)
	startReadLoop(t, client, func(ctx context.Context) {
		client.Serve(ctx, func(message []byte) bool {
			messages <- string(message)
			return false
		})
	})
	assert.Empty(t, identityHeaders(receive(t, header, "the request")))
	assert.JSONEq(t, `{"query":"identity.overlap_challenge","data":{}}`, receive(t, messages, "the message"))
}
