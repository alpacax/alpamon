//go:build !windows

package runner

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestACommandEndsWithTheConnectionThatDeliveredIt(t *testing.T) {
	dispatcher := &cancelTestDispatcher{}
	lease := useLease(t, true)
	client, reports := cancelTestClient(t, dispatcher)
	delivered := lease.Install("", "", time.Now().Add(time.Minute))
	release := make(chan struct{})
	require.NoError(t, client.pool.Submit(t.Context(), func() error { <-release; return nil }))
	client.commandRequestHandler([]byte(`{"query":"command","command":{"id":"queued","shell":"system","line":"ignored"}}`))
	lease.Install("", "", time.Now().Add(time.Minute)) // the agent reconnected while the command waited
	require.False(t, delivered.Live())
	close(release)
	report := receiveCancelReport(t, reports)
	assert.Equal(t, false, report["success"])
	assert.Zero(t, dispatcher.calls.Load())

	client.commandRequestHandler([]byte(`{"query":"command","command":{"id":"live","shell":"system","line":"ignored"}}`))
	report = receiveCancelReport(t, reports)
	assert.Equal(t, true, report["success"])
	assert.EqualValues(t, 1, dispatcher.calls.Load())
}

// fakeLink records what the client asks of its link.
type fakeLink struct {
	mu    sync.Mutex
	calls []string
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

func (l *fakeLink) Receive(_ context.Context, _ *websocket.Conn, message []byte) (bool, error) {
	l.note("receive " + string(message))
	if string(message) == "end" {
		return false, errors.New("ended")
	}
	return string(message) == "work", nil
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
	link := &fakeLink{}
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
