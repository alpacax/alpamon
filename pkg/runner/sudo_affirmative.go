package runner

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// sudoAffirmativeAttempt serializes deadline installation with interruption.
// It never holds its mutex across the write. An interrupt after settlement
// cannot change the deadline used by a subsequent denial.
type sudoAffirmativeAttempt struct {
	mu          sync.Mutex
	conn        net.Conn
	interrupted bool
	wrote       bool
	settled     chan struct{}
}

func newSudoAffirmativeAttempt(conn net.Conn) *sudoAffirmativeAttempt {
	return &sudoAffirmativeAttempt{conn: conn, settled: make(chan struct{})}
}

var errSudoAffirmativeInterrupted = errors.New("sudo affirmative interrupted")

func (a *sudoAffirmativeAttempt) interrupt() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	select {
	case <-a.settled:
		return nil
	default:
	}
	a.interrupted = true
	return a.conn.SetWriteDeadline(time.Now())
}

func (a *sudoAffirmativeAttempt) write(data []byte, deadline time.Time) (int, error) {
	defer a.settle()
	a.mu.Lock()
	if a.interrupted {
		a.mu.Unlock()
		return 0, errSudoAffirmativeInterrupted
	}
	err := a.conn.SetWriteDeadline(deadline)
	a.mu.Unlock()
	if err != nil {
		return 0, err
	}
	a.wrote = true
	n, err := a.conn.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return n, err
}

func (a *sudoAffirmativeAttempt) settle() {
	a.mu.Lock()
	close(a.settled)
	a.mu.Unlock()
}

// writeSudoDenial writes one JSON frame. A progressing short write advances
// the cursor; an unrecoverable write error reports how many bytes were sent.
func writeSudoDenial(conn net.Conn, response SudoApprovalResponse) (int, error) {
	data, err := json.Marshal(response)
	if err != nil {
		return 0, err
	}
	deadline := time.Now().Add(authSocketWriteTimeout)
	if err := conn.SetWriteDeadline(deadline); err != nil {
		timer := time.AfterFunc(time.Until(deadline), func() { _ = conn.Close() })
		defer timer.Stop()
	}
	var total int
	for total < len(data) {
		n, err := conn.Write(data[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
	}
	return total, nil
}

// writeSudoInstanceVerdict caps only an affirmative. The fence callback
// interrupts that attempt and cannot modify a later denial's deadline.
func writeSudoInstanceVerdict(req *SudoRequest, response SudoApprovalResponse) error {
	now := time.Now()
	takenAt := now
	if req.writer != nil && !req.writer.takenAt.IsZero() {
		takenAt = req.writer.takenAt
	}
	deadline := takenAt.Add(authSocketWriteTimeout)
	attempt := newSudoAffirmativeAttempt(req.Connection)
	valid := true
	unregister := func() {}
	if response.Approved && req.fence != nil {
		var expiry time.Time
		expiry, unregister, valid = req.workSession.registerSudoAttempt(req.fence, attempt)
		if !expiry.IsZero() && expiry.Before(deadline) {
			deadline = expiry
		}
	}
	cutoff := deadline.Add(-sudoDenyWriteReserve)
	if response.Approved && (!valid || !now.Before(cutoff)) {
		response.Approved, response.Reason, response.ErrorCode = false, "Work session fenced", ""
	}
	if response.Approved {
		stop := func() bool { return true }
		if req.fence != nil {
			stop = context.AfterFunc(req.fence, func() { _ = attempt.interrupt() })
			if req.fence.Err() != nil {
				_ = attempt.interrupt()
			}
		}
		data, err := json.Marshal(response)
		if err != nil {
			stop()
			attempt.settle()
			unregister()
			return err
		}
		n, err := attempt.write(data, cutoff)
		stop()
		unregister()
		if err == nil || n != 0 || attempt.wrote && sudoSocketClosed(err) {
			return err
		}
		response.Approved, response.Reason, response.ErrorCode = false, "Approval delivery failed", ""
	} else {
		attempt.settle()
		unregister()
	}
	_, err := writeSudoDenial(req.Connection, response)
	return err
}
