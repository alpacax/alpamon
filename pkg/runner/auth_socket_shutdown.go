package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/alpacax/alpamon/v2/internal/safego"
)

// v2.9.3 did not join accepted reads at shutdown. Give them a shared
// grace period without imposing a read deadline on the sockets.
const authShutdownReadGrace = 10 * time.Second

// acceptedAuthSocket tracks the request handler until it completes or hands
// the exact connection to an instance writer. Shutdown never interrupts Read.
type acceptedAuthSocket struct {
	done, read, handed chan struct{}
	readAt             time.Time           // published by closing read
	writer             *sudoInstanceWriter // published by closing handed
}

func (s *acceptedAuthSocket) awaitReply(readGrace context.Context) {
	select {
	case <-s.done:
		return
	case <-readGrace.Done():
		// Prefer a completed read when it and the grace deadline race.
		select {
		case <-s.read:
		default:
			return
		}
	case <-s.read:
	}
	deadline, _ := readGrace.Deadline()
	if s.readAt.After(deadline) {
		return
	}
	select {
	case <-s.done:
	case <-s.handed:
		<-s.writer.finished
	}
}

var errAuthFrameTooLarge = errors.New("auth socket request too large")

const (
	authRequestDrainLimit = 1 << 20
	// Clients send a request in one write, so this covers the rest of one that
	// has started. Before that, PAM may still be looking up the user.
	authRequestReadTimeout = time.Second
)

// Clients finish writing before they read a reply. Give an in-progress write
// time to finish, even when the rejected request has no usable frame boundary.
func drainRejectedAuthRequest(conn net.Conn, reader *io.LimitedReader) {
	defer safego.Recover("auth socket drain", nil)
	end := time.Now().Add(2 * time.Second)
	var buf [8192]byte
	for reader.N > 0 {
		now := time.Now()
		if !now.Before(end) {
			return
		}
		deadline := now.Add(250 * time.Millisecond)
		if end.Before(deadline) {
			deadline = end
		}
		if err := conn.SetReadDeadline(deadline); err != nil {
			return
		}
		n, err := reader.Read(buf[:])
		if n == 0 || err != nil {
			return
		}
	}
}

// PAM sends one JSON object and waits for a reply without a trailing newline.
// started runs once the first bytes have arrived.
func readAuthRequest(reader io.Reader, started func()) (data []byte, err error) {
	defer safego.Recover("auth socket read", func() { err = errors.New("auth socket read failed") })
	limited := &io.LimitedReader{R: reader, N: authSocketReadBufferSize}
	// Fill from the socket in request-sized reads while Decode finds the first
	// object's end regardless of where the stream was split.
	buffered := bufio.NewReaderSize(limited, authSocketReadBufferSize)
	if _, err := buffered.Peek(1); err == nil {
		started()
	}
	decoder := json.NewDecoder(buffered)
	var frame json.RawMessage
	if err := decoder.Decode(&frame); err != nil {
		if limited.N == 0 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			return nil, errAuthFrameTooLarge
		}
		return nil, err
	}
	if len(frame) == 0 || frame[0] != '{' {
		return nil, errors.New("expected auth request object")
	}
	return frame, nil
}

// releaseAuthOwner uses the release's lookup for shutdown decisions.
func (am *AuthManager) releaseAuthOwner(pid, parent int, binding sudoPeerBinding, resolve sudoIdentityResolver, releaseSID []func(int) (int, bool)) (*SessionInfo, bool) {
	var sid int
	var sidOK bool
	if len(releaseSID) == 0 {
		id := resolve(pid, parent, binding)
		sid, sidOK, parent = id.sid, id.sidOK, id.parent
	} else {
		sid, sidOK = releaseSID[0](pid)
	}
	am.mu.RLock()
	defer am.mu.RUnlock()
	owner, _ := am.lookupSessionLocked(sid, sidOK, parent)
	return owner, am.blockLocalSudo
}
