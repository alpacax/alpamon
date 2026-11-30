package runner

import (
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
	defer func() {
		a.mu.Lock()
		close(a.settled)
		a.mu.Unlock()
	}()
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
	n, err := a.conn.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return n, err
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
