package runner

import (
	"context"
	"encoding/binary"
	"io"
	"time"

	"github.com/rs/zerolog/log"
)

const terminalInputTokenSize = 8

// Governed input reaches the terminal in chunks of at most
// terminalInputChunk bytes, each written while the session's input fence is
// held, and the fence is held for at most terminalInputWriteTimeout per
// chunk. A Pause or End therefore waits at most that long for input it lets
// through, even where the terminal has no write deadline (a Darwin PTY,
// Windows ConPTY). A chunk still being written when the fence is given back
// may reach the terminal later, so a Pause that finds such a write reports
// failed with input_in_flight instead of confirmed. An End checks again
// after it tears down the session's processes, which can return the write,
// and reports input_in_flight only if the write is still pending then.
const (
	terminalInputChunk        = 4 << 10
	terminalInputWriteTimeout = time.Second
	// terminalInputRecheck is how often input waiting for a stalled write
	// checks whether the session is still allowed input.
	terminalInputRecheck = 100 * time.Millisecond
)

// terminalInput is the governed input path of one terminal.
type terminalInput struct {
	// writer replaces the terminal in tests.
	writer io.Writer
	// inflight carries the result of a chunk the terminal has not yet
	// taken. Only the terminal's input writer touches it.
	inflight chan terminalWrite
}

type terminalWrite struct {
	n   int
	err error
}

// enqueueInput tags governed input with the fence version at receipt. This
// metadata stays inside wsToPty and is removed before writing to the terminal.
func (pc *PtyClient) enqueueInput(ctx context.Context, msg []byte) bool {
	token, allowed := pc.workSession.inputToken()
	if !allowed {
		return true
	}
	if pc.workSession != nil {
		queued := make([]byte, terminalInputTokenSize+len(msg))
		binary.BigEndian.PutUint64(queued, token)
		copy(queued[terminalInputTokenSize:], msg)
		msg = queued
	}
	select {
	case pc.wsToPty <- msg:
		return true
	case <-ctx.Done():
		return false
	}
}

// writeQueuedInput writes governed input only while the session's input
// fence is held and the input's fence version is current; the rest is
// dropped once the session is fenced.
func (pc *PtyClient) writeQueuedInput(msg []byte) error {
	if pc.workSession == nil {
		return pc.writeInput(msg)
	}
	if len(msg) < terminalInputTokenSize {
		return nil
	}
	token := binary.BigEndian.Uint64(msg)
	msg = msg[terminalInputTokenSize:]
	for len(msg) > 0 {
		allowed, err := pc.awaitInflightInput(token)
		if err != nil {
			return err
		}
		release, ok := pc.workSession.beginInput(token)
		if !allowed || !ok {
			release()
			log.Debug().Str("session_id", pc.sessionID).Int("size", len(msg)).Msg("Dropped terminal input of a fenced work session.")
			return nil
		}
		chunk := msg[:min(len(msg), terminalInputChunk)]
		n, err, done := pc.writeChunk(chunk, pc.workSession.inputWriteStarted())
		release()
		if !done {
			// The terminal is still taking the chunk.
			msg = msg[len(chunk):]
			continue
		}
		msg = msg[n:]
		if err != nil {
			return err
		}
	}
	return nil
}

// writeChunk writes chunk off the caller's goroutine and waits for it at
// most terminalInputWriteTimeout. A write not done by then stays in flight;
// returned reports when it returns.
func (pc *PtyClient) writeChunk(chunk []byte, returned func()) (int, error, bool) {
	result := make(chan terminalWrite, 1)
	go func() {
		var n int
		var err error
		if pc.input.writer != nil {
			n, err = pc.input.writer.Write(chunk)
		} else {
			n, err = pc.writeTerminal(chunk)
		}
		returned()
		result <- terminalWrite{n: n, err: err}
	}()
	timer := time.NewTimer(terminalInputWriteTimeout)
	defer timer.Stop()
	select {
	case written := <-result:
		return written.n, written.err, true
	case <-timer.C:
		pc.input.inflight = result
		return 0, nil, false
	}
}

// awaitInflightInput waits, without the input fence, for a chunk the
// terminal has not yet taken, and reports false once the session no longer
// allows input tagged with token.
func (pc *PtyClient) awaitInflightInput(token uint64) (bool, error) {
	if pc.input.inflight == nil {
		return true, nil
	}
	ticker := time.NewTicker(terminalInputRecheck)
	defer ticker.Stop()
	for {
		select {
		case written := <-pc.input.inflight:
			pc.input.inflight = nil
			return true, written.err
		case <-ticker.C:
			release, allowed := pc.workSession.beginInput(token)
			release()
			if !allowed {
				return false, nil
			}
		}
	}
}

func (pc *PtyClient) writeToPty(ctx context.Context, cancel context.CancelFunc) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-pc.wsToPty:
			if err := pc.writeQueuedInput(msg); err != nil {
				cancel()
				return
			}
		}
	}
}
