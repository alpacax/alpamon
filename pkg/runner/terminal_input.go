package runner

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"time"

	"github.com/rs/zerolog/log"
)

const terminalInputTokenSize = 8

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

// terminalInputWriteTimeout bounds one terminal write, and so how long a
// Pause waits for input it lets through to be written.
const terminalInputWriteTimeout = time.Second

// writeQueuedInput writes governed input only while the session's input
// fence is held and the input's fence version is current. A Pause takes the
// fence before it reports, so input checked before the Pause is written
// before the report and none after it. A write the terminal does not take
// within terminalInputWriteTimeout gives the fence back, and the rest is
// written only while the session still allows it.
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
		release, allowed := pc.workSession.beginInput(token)
		if !allowed {
			log.Debug().Str("session_id", pc.sessionID).Int("size", len(msg)).Msg("Dropped terminal input of a fenced work session.")
			return nil
		}
		n, err := pc.writeTerminal(msg, terminalInputWriteTimeout)
		release()
		msg = msg[n:]
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			return err
		}
	}
	return nil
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
