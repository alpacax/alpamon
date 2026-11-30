package runner

import (
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stalledTerminal takes no input until release is closed, as a terminal
// whose reader stopped does, on any platform.
type stalledTerminal struct {
	mu      sync.Mutex
	writes  [][]byte
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *stalledTerminal) Write(p []byte) (int, error) {
	s.once.Do(func() { close(s.started) })
	<-s.release
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes = append(s.writes, append([]byte(nil), p...))
	return len(p), nil
}

func (s *stalledTerminal) written() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for _, w := range s.writes {
		total += len(w)
	}
	return total
}

func governedInput(t *testing.T, binding *workSessionBinding, msg []byte) []byte {
	t.Helper()
	token, allowed := binding.inputToken()
	require.True(t, allowed)
	queued := make([]byte, terminalInputTokenSize+len(msg))
	binary.BigEndian.PutUint64(queued, token)
	copy(queued[terminalInputTokenSize:], msg)
	return queued
}

func TestPauseIsBoundedByAStalledTerminalWrite(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)
	release, err := r.admit(context.Background(), attribution(0), "cmd-open")
	require.NoError(t, err)
	defer release()
	other := protocol.WorkSession{ID: otherWSID, ExpiresAt: wsNow.Add(time.Hour)}
	releaseOther, err := r.admit(context.Background(), other, "cmd-other")
	require.NoError(t, err)
	defer releaseOther()

	terminal := &stalledTerminal{started: make(chan struct{}), release: make(chan struct{})}
	binding := &workSessionBinding{registry: r, attribution: attribution(0)}
	pc := &PtyClient{sessionID: "websh-1", workSession: binding, input: terminalInput{writer: terminal}}
	written := make(chan error, 1)
	go func() { written <- pc.writeQueuedInput(governedInput(t, binding, make([]byte, 8*terminalInputChunk))) }()
	<-terminal.started

	paused := make(chan struct{})
	start := time.Now()
	go func() { (&ControlClient{workSessions: r}).HandleMessage(pauseFrame(t, 1)); close(paused) }()
	// The Pause waits for the in-flight chunk without the action lock.
	started := make(chan error, 1)
	go func() {
		release, err := (&workSessionBinding{registry: r, attribution: other}).beginProcessStart()
		if err == nil {
			release()
		}
		started <- err
	}()
	select {
	case err := <-started:
		assert.NoError(t, err)
	case <-time.After(terminalInputWriteTimeout / 2):
		assert.Fail(t, "another session's start waited for a stalled terminal")
	}
	select {
	case <-paused:
		assert.Less(t, time.Since(start), terminalInputWriteTimeout+500*time.Millisecond)
	case <-time.After(3 * terminalInputWriteTimeout):
		assert.Fail(t, "Pause waited for a stalled terminal write")
	}
	assert.Equal(t, controlResultConfirmed, server.lastResult(t).Result)

	select {
	case err := <-written:
		assert.NoError(t, err, "the rest of the input is dropped once the session is paused")
	case <-time.After(3 * terminalInputWriteTimeout):
		assert.Fail(t, "the input path kept waiting for a stalled terminal after the Pause")
	}
	close(terminal.release)
	assert.Eventually(t, func() bool { return terminal.written() == terminalInputChunk }, time.Second, 10*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, terminalInputChunk, terminal.written(), "at most the chunk in flight at the Pause reaches the terminal")
}
