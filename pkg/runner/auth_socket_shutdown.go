package runner

import (
	"net"
	"sync"
	"time"
)

// acceptedAuthSocket owns local replies until an admitted request takes over.
type acceptedAuthSocket struct {
	net.Conn
	manager *AuthManager
	writer  *sudoInstanceWriter // publication is protected by manager.socketMu
	mu      sync.Mutex
	written int
	closed  bool
}

func (s *acceptedAuthSocket) stopping() bool {
	s.manager.socketMu.Lock()
	defer s.manager.socketMu.Unlock()
	return s.manager.socketsStopped
}

func (s *acceptedAuthSocket) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.stopping() {
		return nil
	}
	s.closed = true
	return s.Conn.Close()
}

func (s *acceptedAuthSocket) Write(data []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.stopping() {
		return 0, net.ErrClosed
	}
	n, err := s.Conn.Write(data)
	s.written += n
	return n, err
}

func (s *acceptedAuthSocket) SetWriteDeadline(deadline time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.stopping() {
		return net.ErrClosed
	}
	return s.Conn.SetWriteDeadline(deadline)
}

func (s *acceptedAuthSocket) shutdown() {
	if s.writer != nil {
		<-s.writer.finished
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.written == 0 {
		s.manager.denyAcceptedAuthSocket(s.Conn)
	} else {
		_ = s.Conn.Close()
	}
}

func (am *AuthManager) denyAcceptedAuthSocket(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	am.sendSudoApprovalResponse(conn, SudoApprovalRequest{}, false, "Service shutdown", "")
}

func (s *acceptedAuthSocket) writeReply(write func(net.Conn)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.stopping() {
		return
	}
	write(authReplyCounter{s.Conn, &s.written})
}

type authReplyCounter struct {
	net.Conn
	written *int
}

func (c authReplyCounter) Write(data []byte) (int, error) {
	n, err := c.Conn.Write(data)
	*c.written += n
	return n, err
}
