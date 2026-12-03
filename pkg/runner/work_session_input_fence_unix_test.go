//go:build !windows

package runner

import (
	"context"
	"encoding/binary"
	"os"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fencedTerminal is a terminal of an active Work Session that writes into
// a pipe nobody reads.
func fencedTerminal(t *testing.T) (*PtyClient, *WorkSessionRegistry, *fakeControlServer) {
	t.Helper()
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)
	release, err := r.admit(context.Background(), attribution(0), "cmd-open")
	require.NoError(t, err)
	t.Cleanup(release)
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
	pc := &PtyClient{sessionID: "websh-1", ptmx: writer, workSession: &workSessionBinding{registry: r, attribution: attribution(0)}}
	return pc, r, server
}

func queuedInput(t *testing.T, pc *PtyClient, msg []byte) []byte {
	t.Helper()
	token, allowed := pc.workSession.inputToken()
	require.True(t, allowed)
	queued := make([]byte, terminalInputTokenSize+len(msg))
	binary.BigEndian.PutUint64(queued, token)
	copy(queued[terminalInputTokenSize:], msg)
	return queued
}

func TestCheckedTerminalInputCannotCrossAPause(t *testing.T) {
	pc, r, server := fencedTerminal(t)
	token, _ := pc.workSession.inputToken()
	releaseInput, allowed := pc.workSession.beginInput(token)
	require.True(t, allowed)

	paused := make(chan struct{})
	go func() { (&ControlClient{workSessions: r}).HandleMessage(pauseFrame(t, 1)); close(paused) }()
	select {
	case <-paused:
		assert.Fail(t, "Pause reported while checked input was still being written")
	case <-time.After(100 * time.Millisecond):
	}
	releaseInput()
	<-paused
	assert.Equal(t, controlResultConfirmed, server.lastResult(t).Result)

	releaseInput, allowed = pc.workSession.beginInput(token)
	releaseInput()
	assert.False(t, allowed, "input checked before the Pause is not written after it")
}

func TestPauseWaitsAtMostOneWriteTimeoutForABlockedTerminal(t *testing.T) {
	pc, r, server := fencedTerminal(t)
	// Fill the pipe before starting the governed write so the first chunk
	// stays in flight regardless of the host's pipe capacity or scheduling.
	require.NoError(t, pc.ptmx.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)))
	_, err := pc.ptmx.Write(make([]byte, 4<<20))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, pc.ptmx.SetWriteDeadline(time.Time{}))
	session := r.sessions[wsID]
	input := queuedInput(t, pc, make([]byte, 2*terminalInputChunk))
	written := make(chan error, 1)
	go func() { written <- pc.writeQueuedInput(input) }()
	require.Eventually(t, func() bool { return session.inputWrites.Load() > 0 }, time.Second, time.Millisecond)

	start := time.Now()
	(&ControlClient{workSessions: r}).HandleMessage(pauseFrame(t, 1))
	assert.Less(t, time.Since(start), terminalInputWriteTimeout+500*time.Millisecond)
	assert.Equal(t, controlResultFailed, server.lastResult(t).Result)
	assert.Equal(t, "input_in_flight", server.lastResult(t).Error, "the stalled chunk may still reach the terminal")
	select {
	case err := <-written:
		assert.NoError(t, err, "the rest of the input is dropped once the session is paused")
	case <-time.After(2 * terminalInputWriteTimeout):
		assert.Fail(t, "the blocked write did not give up after the Pause")
	}
}

func TestPauseIsBoundedByARealTerminal(t *testing.T) {
	pc, r, server := fencedTerminal(t)
	ptmx, tty, err := pty.Open()
	require.NoError(t, err)
	t.Cleanup(func() { _ = tty.Close(); _ = ptmx.Close() })
	// Nobody reads the terminal, so its input queue fills.
	pc.ptmx = ptmx
	written := make(chan error, 1)
	go func() { written <- pc.writeQueuedInput(queuedInput(t, pc, make([]byte, 4<<20))) }()
	time.Sleep(100 * time.Millisecond)

	start := time.Now()
	(&ControlClient{workSessions: r}).HandleMessage(pauseFrame(t, 1))
	assert.Less(t, time.Since(start), terminalInputWriteTimeout+500*time.Millisecond)
	// A Linux PTY nobody reads stalls the write; a Darwin PTY takes it.
	if result := server.lastResult(t); result.Result != controlResultConfirmed {
		assert.Equal(t, controlResultFailed, result.Result)
		assert.Equal(t, "input_in_flight", result.Error)
	}
	select {
	case err := <-written:
		assert.NoError(t, err)
	case <-time.After(3 * terminalInputWriteTimeout):
		assert.Fail(t, "the input path kept waiting for the terminal after the Pause")
	}
}
