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
	"github.com/rs/zerolog/log"
)

var (
	errRetired = errors.New("the connection has been retired")
	// Only a challenge for a new connection shows whether the credential is good.
	errCredentialRefused = errors.New("the server credential was refused")
	// The disk came from the host that registered the server or made the key.
	errCopiedRegistration = errors.New("another host registered this server")
	errUnclearHost        = errors.New("it is not clear that this host registered this server")
	errCopiedKey          = errors.New("another host made this key")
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
	deadline agentlease.Instant
	end      *time.Timer // retires the link at the deadline
}

type pendingRenewal struct {
	nonce    string
	sent     agentlease.Instant
	expires  agentlease.Instant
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
func (l *link) admit(message admitted, deadline agentlease.Instant, install func() *agentlease.Grant) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.retired() {
		return false
	}
	l.connection, l.generation, l.grant = message.connection, message.generation, install()
	l.renewing.Lock()
	defer l.renewing.Unlock()
	l.deadline = deadline
	l.end = time.AfterFunc(untilCheck(deadline), l.endOnTime)
	return true
}

// endOnTime retires the link once its grant has run out, also while a write hangs.
func (l *link) endOnTime() {
	l.renewing.Lock()
	ended := l.deadline.Passed()
	if !ended && !l.retired() {
		l.end.Reset(untilCheck(l.deadline))
	}
	l.renewing.Unlock()
	if ended && !l.retired() {
		log.Warn().Msg("The grant of the backhaul connection ran out; reconnecting.")
		l.retire(false)
	}
}

// untilCheck is how long a timer for end may run. A timer stands still while the
// machine is suspended, so the clock is checked every second.
func untilCheck(end agentlease.Instant) time.Duration {
	return min(max(end.Until(), 0), time.Second)
}

// write sends data by the deadline, if the link may still speak. before runs
// just ahead of the write, under the same check.
func (l *link) write(data any, deadline agentlease.Instant, before func()) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.retired() || (l.grant != nil && !l.grant.Live()) || deadline.Passed() {
		return errRetired
	}
	if before != nil {
		before()
	}
	if err := l.conn.SetWriteDeadline(time.Now().Add(deadline.Until())); err != nil {
		return err
	}
	if err := l.conn.WriteJSON(data); err != nil {
		_ = l.conn.Close() // a failed write leaves the socket unusable
		return err
	}
	return nil
}

// renew keeps the grant alive until the link retires or a renewal fails.
func (l *link) renew(issued time.Duration, sent agentlease.Instant, limit time.Duration) error {
	for {
		l.waitUntil(sent.Add(min(renewInterval, issued/2)), nil)
		if l.retired() {
			return nil
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		request := &pendingRenewal{nonce: base64.StdEncoding.EncodeToString(raw), accepted: make(chan time.Duration, 1)}
		l.renewing.Lock()
		deadline := l.deadline
		l.renewing.Unlock()
		deadline = agentlease.Earlier(deadline, agentlease.Now().Add(limit))
		err := l.write(frame("grant_renew", renewal{l.connection, l.generation, request.nonce}), deadline, func() {
			request.sent = agentlease.Now()
			l.renewing.Lock()
			defer l.renewing.Unlock()
			request.expires = agentlease.Earlier(l.deadline, request.sent.Add(limit))
			l.pending = request
		})
		if l.retired() {
			return nil
		}
		if err != nil {
			return fmt.Errorf("send grant renewal: %w", err)
		}
		accepted, answered := l.waitUntil(request.expires, request.accepted)
		switch {
		case answered:
			issued, sent = accepted, request.sent
		case l.retired():
			return nil
		default:
			return errors.New("the grant was not renewed in time")
		}
	}
}

// waitUntil waits for a value from accepted, for the end of the link or until end.
func (l *link) waitUntil(end agentlease.Instant, accepted <-chan time.Duration) (value time.Duration, answered bool) {
	for {
		timer := time.NewTimer(untilCheck(end))
		select {
		case <-l.done:
			timer.Stop()
			return 0, false
		case value = <-accepted:
			timer.Stop()
			return value, true
		case <-timer.C:
			if end.Passed() {
				return 0, false
			}
		}
	}
}

// renewed applies one grant_renewed message that just arrived. An answer to
// another request is ignored. An error ends the authority of the link.
func (l *link) renewed(data members) error {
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
	if request.expires.Passed() || deadline.Passed() || !l.grant.Extend(deadline) {
		return errors.New("the grant was renewed too late")
	}
	l.deadline = deadline
	l.end.Reset(untilCheck(deadline))
	request.accepted <- grant
	return nil
}
