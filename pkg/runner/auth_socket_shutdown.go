package runner

import (
	"bytes"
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

const authRequestDrainLimit = 1 << 20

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
func readAuthRequest(reader io.Reader) (data []byte, err error) {
	defer safego.Recover("auth socket read", func() { err = errors.New("auth socket read failed") })
	buf := make([]byte, authSocketReadBufferSize+1)
	total := 0
	for {
		n, readErr := reader.Read(buf[total:])
		total += n
		if total > authSocketReadBufferSize {
			return nil, errAuthFrameTooLarge
		}
		frame := buf[:total]
		if json.Valid(frame) {
			return frame, nil
		}
		if readErr != nil {
			return nil, readErr
		}
		var raw json.RawMessage
		err := json.NewDecoder(bytes.NewReader(frame)).Decode(&raw)
		if !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return nil, errors.New("invalid auth socket request")
		}
	}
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
