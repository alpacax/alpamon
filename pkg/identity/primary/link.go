package primary

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/gorilla/websocket"
)

var (
	errRetired = errors.New("the connection has been retired")
	// Only a challenge for a new connection shows whether the credential is good.
	errCredentialRefused = errors.New("the server credential was refused")
)

// link is one socket. Once retired it writes nothing, whatever still holds it.
type link struct {
	conn *websocket.Conn
	// done is closed on retirement, before anything waits for the writer.
	done chan struct{}
	once sync.Once

	// mu is held from the check that the link may speak to the end of the write.
	mu sync.Mutex

	// Set by admit.
	connection string
	generation string
	grant      *agentlease.Grant
	// lastProbe and expiry are owned by the read loop.
	lastProbe time.Time
	expiry    *time.Timer

	renewing sync.Mutex // guards the fields below
	pending  *pendingRenewal
	deadline time.Time
}

type pendingRenewal struct {
	nonce    string
	sent     time.Time
	expires  time.Time
	accepted chan time.Duration
}

func newLink(conn *websocket.Conn) *link {
	return &link{conn: conn, done: make(chan struct{})}
}

func (l *link) retired() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

// retire ends the link and everything opened under its grant. When it returns,
// no write is running or can start.
func (l *link) retire(clean bool) {
	l.once.Do(func() {
		close(l.done)
		if clean {
			_ = l.conn.WriteControl(websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
		}
		_ = l.conn.Close() // also ends a write that is stuck
		l.mu.Lock()
		grant := l.grant
		l.mu.Unlock()
		grant.End()
	})
}

// admit gives the link its grant, unless it was retired meanwhile.
func (l *link) admit(message admitted, deadline time.Time, install func() *agentlease.Grant) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.retired() {
		return false
	}
	l.connection, l.generation, l.deadline = message.connection, message.generation, deadline
	l.grant = install()
	return true
}

// write sends data by the deadline, if the link may still speak. before runs
// just ahead of the write, under the same check.
func (l *link) write(data any, deadline time.Time, before func()) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.retired() || (l.grant != nil && !l.grant.Live()) || !time.Now().Before(deadline) {
		return errRetired
	}
	if before != nil {
		before()
	}
	if err := l.conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	if err := l.conn.WriteJSON(data); err != nil {
		_ = l.conn.Close() // a failed write leaves the socket unusable
		return err
	}
	return nil
}

// renew keeps the grant alive until the link retires or a renewal fails.
func (l *link) renew(issued time.Duration, sent time.Time, limit time.Duration) error {
	for {
		timer := time.NewTimer(time.Until(sent.Add(min(renewInterval, issued/2))))
		select {
		case <-l.done:
			timer.Stop()
			return nil
		case <-timer.C:
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		request := &pendingRenewal{nonce: base64.StdEncoding.EncodeToString(raw), accepted: make(chan time.Duration, 1)}
		l.renewing.Lock()
		deadline := l.deadline
		l.renewing.Unlock()
		deadline = earlier(deadline, time.Now().Add(limit))
		err := l.write(frame("grant_renew", renewal{l.connection, l.generation, request.nonce}), deadline, func() {
			request.sent = time.Now()
			l.renewing.Lock()
			defer l.renewing.Unlock()
			request.expires = earlier(l.deadline, request.sent.Add(limit))
			l.pending = request
		})
		if err != nil {
			return fmt.Errorf("send grant renewal: %w", err)
		}
		timer = time.NewTimer(time.Until(request.expires))
		select {
		case <-l.done:
			timer.Stop()
			return nil
		case issued = <-request.accepted:
			timer.Stop()
			sent = request.sent
		case <-timer.C:
			return errors.New("the grant was not renewed in time")
		}
	}
}

// renewed applies one grant_renewed message received at now. An answer to
// another request is ignored. An error ends the authority of the link.
func (l *link) renewed(data members, now time.Time) error {
	reply, grant, err := parseRenewed(data)
	if err != nil {
		return err
	}
	l.renewing.Lock()
	defer l.renewing.Unlock()
	request := l.pending
	if request == nil || reply != (renewal{l.connection, l.generation, request.nonce}) {
		return nil
	}
	l.pending = nil
	deadline := request.sent.Add(grant)
	if !now.Before(request.expires) || !now.Before(deadline) || !l.grant.Extend(deadline) {
		return errors.New("the grant was renewed too late")
	}
	l.deadline = deadline
	request.accepted <- grant
	return nil
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
