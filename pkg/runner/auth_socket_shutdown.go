package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/alpacax/alpamon/v2/internal/safego"
)

// v2.9.3 did not join accepted reads at shutdown. Give them a shared
// grace period; shutdown sets no read deadline on the sockets.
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
	authSudoArgsReadLimit = 24576
	// Clients send a request in one write, so this covers the rest of one that
	// has started. Before that, PAM may still be looking up the user.
	authRequestReadTimeout = time.Second
)

type sudoArgumentFields struct {
	Command json.RawMessage `json:"command"`
	Args    json.RawMessage `json:"args"`
}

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
	limited := &io.LimitedReader{R: reader, N: authSudoArgsReadLimit}
	// Fill from the socket in request-sized reads while Decode finds the first
	// object's end regardless of where the stream was split.
	buffered := bufio.NewReaderSize(limited, authSocketReadBufferSize)
	if _, err := buffered.Peek(1); err == nil {
		started()
	}
	decoder := json.NewDecoder(buffered)
	var frame json.RawMessage
	if err := decoder.Decode(&frame); err != nil {
		var syntaxError *json.SyntaxError
		if authSudoArgsReadLimit-limited.N >= authSocketReadBufferSize && !errors.As(err, &syntaxError) {
			return nil, errAuthFrameTooLarge
		}
		return nil, err
	}
	if len(frame) == 0 || frame[0] != '{' {
		return nil, errors.New("expected auth request object")
	}
	if decoder.InputOffset() > authSocketReadBufferSize {
		var fields struct {
			Type string `json:"type"`
			sudoArgumentFields
		}
		if err := json.Unmarshal(frame, &fields); err != nil ||
			fields.Type != "sudo_approval" || len(fields.Command) != 0 || decodeSudoArgs(fields.Args) == nil {
			return nil, errAuthFrameTooLarge
		}
	}
	return frame, nil
}

// decodeSudoArgs returns nil for absent or invalid arguments. A present empty
// list stays non-nil so the POST can distinguish it from omission.
func decodeSudoArgs(raw json.RawMessage) []string {
	var words []*string
	if err := json.Unmarshal(raw, &words); err != nil || words == nil {
		return nil
	}
	args := make([]string, len(words))
	for i, word := range words {
		if word == nil || !validSudoArg(*word) {
			return nil
		}
		args[i] = *word
	}
	return args
}

func validSudoArg(arg string) bool {
	if strings.ContainsRune(arg, 0) {
		return false
	}
	const replacement = string(utf8.RuneError)
	for {
		_, rest, found := strings.Cut(arg, replacement)
		if !found {
			return true
		}
		if next, doubled := strings.CutPrefix(rest, replacement); doubled {
			arg = next
			continue
		}
		const upperHex = "0123456789ABCDEF"
		if len(rest) < 2 || strings.IndexByte(upperHex, rest[0]) == -1 || strings.IndexByte(upperHex, rest[1]) == -1 {
			return false
		}
		arg = rest[2:]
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
