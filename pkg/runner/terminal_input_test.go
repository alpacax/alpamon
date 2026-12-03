package runner

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"testing/synctest"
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

func governedInput(t *testing.T, binding *workSessionBinding, msg []byte) terminalFrame {
	t.Helper()
	token, allowed := binding.inputToken()
	require.True(t, allowed)
	return terminalFrame{token, msg}
}

func TestExpiryReadPreservesArrivalGeneration(t *testing.T) {
	for _, operation := range []string{"frame", "sudo"} {
		for _, change := range []string{"extension", "pause-resume", "replacement"} {
			t.Run(operation+"/"+change, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					server := &fakeControlServer{}
					server.set(workSessionActive, 1)
					ws := attribution(1)
					r := newTestRegistry(server)
					release, err := r.admit(t.Context(), ws, "original")
					require.NoError(t, err)
					defer release()
					s := r.sessions[ws.ID]
					s.expiresAt = wsNow
					started, finish := make(chan struct{}), make(chan struct{})
					r.readState = func(context.Context, string) (WorkSessionSnapshot, error) {
						close(started)
						<-finish
						return server.state, nil
					}
					b := &workSessionBinding{r, ws}
					var output bytes.Buffer
					pc := &PtyClient{workSession: b, wsToPty: make(chan terminalFrame, 1), input: terminalInput{writer: &output}}
					result := make(chan bool, 1)
					go func() {
						if operation == "sudo" {
							result <- b.sudoFence() != nil
						} else {
							if !pc.enqueueInput(t.Context(), []byte("frame")) {
								result <- false
								return
							}
							result <- pc.writeQueuedInput(t.Context(), <-pc.wsToPty) == nil
						}
					}()
					<-started
					switch change {
					case "pause-resume":
						cc := &ControlClient{workSessions: r}
						cc.HandleMessage(pauseFrame(t, 2))
						cc.HandleMessage(resumeFrame(t, 3))
					case "replacement":
						r.mu.Lock()
						delete(r.sessions, ws.ID)
						replacement := r.session(ws.ID)
						replacement.known, replacement.state, replacement.expiresAt = true, workSessionActive, ws.ExpiresAt
						replacement.controlVersion = s.controlVersion
						r.mu.Unlock()
					}
					close(finish)
					accepted := <-result
					if operation == "sudo" {
						assert.Equal(t, change == "extension", accepted)
						return
					}
					require.True(t, accepted)
					if change == "extension" {
						assert.Equal(t, "frame", output.String())
					} else {
						assert.Empty(t, output.String())
					}
				})
			})
		}
	}
}

func TestFramesDuringExpiryRead(t *testing.T) {
	for _, change := range []string{"pause-resume", "extension", "close"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &fakeControlServer{}
				server.set(workSessionActive, 1)
				r, ws := newTestRegistry(server), attribution(1)
				release, err := r.admit(t.Context(), ws, "original")
				require.NoError(t, err)
				defer release()
				r.sessions[ws.ID].expiresAt = wsNow
				started, finish := make(chan struct{}), make(chan struct{})
				r.readState = func(context.Context, string) (WorkSessionSnapshot, error) {
					close(started)
					<-finish
					return server.state, nil
				}
				var output bytes.Buffer
				pc := &PtyClient{workSession: &workSessionBinding{r, ws}, wsToPty: make(chan terminalFrame, 4), input: terminalInput{writer: &output}}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				frames := make(chan string, 3)
				readDone, writeDone := make(chan struct{}), make(chan struct{})
				go func() {
					defer close(readDone)
					for frame := range frames {
						if !pc.enqueueInput(ctx, []byte(frame)) {
							return
						}
					}
				}()
				go func() { defer close(writeDone); pc.writeToPty(ctx, cancel) }()
				frames <- "first"
				<-started
				cc := &ControlClient{workSessions: r}
				if change == "pause-resume" {
					cc.HandleMessage(pauseFrame(t, 2))
				}
				frames <- "second"
				synctest.Wait()
				assert.Empty(t, frames, "the reader must consume the second frame during the read")
				if change == "pause-resume" {
					cc.HandleMessage(resumeFrame(t, 3))
					frames <- "third"
				}
				close(frames)
				if change == "close" {
					cancel()
					synctest.Wait()
					select {
					case <-readDone:
					default:
						t.Error("reader still waiting after close")
					}
					select {
					case <-writeDone:
					default:
						t.Error("writer still waiting after close")
					}
				}
				close(finish)
				<-readDone
				synctest.Wait()
				cancel()
				<-writeDone
				want := map[string]string{"pause-resume": "third", "extension": "firstsecond", "close": ""}
				assert.Equal(t, want[change], output.String())
			})
		})
	}
}

func TestFullGovernedInputQueueWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeControlServer{}
		server.set(workSessionActive, 1)
		r, ws := newTestRegistry(server), attribution(1)
		release, err := r.admit(t.Context(), ws, "original")
		require.NoError(t, err)
		defer release()
		pc := &PtyClient{workSession: &workSessionBinding{r, ws}, wsToPty: make(chan terminalFrame, 1)}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		require.True(t, pc.enqueueInput(ctx, []byte("first")))
		queued := make(chan bool, 1)
		go func() { queued <- pc.enqueueInput(ctx, []byte("second")) }()
		synctest.Wait()
		assert.Empty(t, queued, "a full queue must hold the reader, not close the terminal")
		assert.Equal(t, "first", string((<-pc.wsToPty).data))
		assert.True(t, <-queued)
		go func() { queued <- pc.enqueueInput(ctx, []byte("third")) }()
		synctest.Wait()
		cancel()
		assert.False(t, <-queued, "a closed terminal must release the reader")
	})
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
	go func() {
		written <- pc.writeQueuedInput(t.Context(), governedInput(t, binding, make([]byte, 8*terminalInputChunk)))
	}()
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
	// The chunk the terminal has not taken may still reach it.
	assert.Equal(t, controlResultFailed, server.lastResult(t).Result)
	assert.Equal(t, "input_in_flight", server.lastResult(t).Error)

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

// stalledSession is an active session with a terminal whose writes block
// until released.
func stalledSession(t *testing.T) (*WorkSessionRegistry, *fakeControlServer, *recordingControl, *PtyClient, *stalledTerminal) {
	t.Helper()
	r, server, control, pc, terminal, _ := stalledInput(t)
	return r, server, control, pc, terminal
}

// stalledInput is stalledSession that also returns a channel closed once
// the input path has timed out on the stalled chunk and released the input
// lock, leaving the chunk in flight.
func stalledInput(t *testing.T) (*WorkSessionRegistry, *fakeControlServer, *recordingControl, *PtyClient, *stalledTerminal, <-chan struct{}) {
	t.Helper()
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)
	control := &recordingControl{}
	r.processes = control
	release, err := r.admit(context.Background(), attribution(0), "cmd-open")
	require.NoError(t, err)
	t.Cleanup(release)
	terminal := &stalledTerminal{started: make(chan struct{}), release: make(chan struct{})}
	binding := &workSessionBinding{registry: r, attribution: attribution(0)}
	pc := &PtyClient{sessionID: "websh-1", workSession: binding, input: terminalInput{writer: terminal}}
	written := make(chan error, 1)
	released := make(chan struct{})
	go func() {
		written <- pc.writeQueuedInput(t.Context(), governedInput(t, binding, []byte("ls\n")))
		close(released)
	}()
	<-terminal.started
	t.Cleanup(func() {
		select {
		case <-terminal.release:
		default:
			close(terminal.release)
		}
		<-written
	})
	return r, server, control, pc, terminal, released
}

func TestPauseConfirmsAChunkWrittenWithinTheBound(t *testing.T) {
	r, server, _, _, terminal := stalledSession(t)
	paused := make(chan struct{})
	go func() { (&ControlClient{workSessions: r}).HandleMessage(pauseFrame(t, 1)); close(paused) }()
	require.Eventually(t, func() bool { return !r.inputAllowed(wsID) }, time.Second, time.Millisecond)
	// The terminal takes the chunk while the Pause still waits for it.
	close(terminal.release)
	<-paused
	assert.Equal(t, controlResultConfirmed, server.lastResult(t).Result)
	assert.Empty(t, server.lastResult(t).Error)
}

func TestEndReportsInputStillInFlight(t *testing.T) {
	r, server, control, _, _ := stalledSession(t)
	(&ControlClient{workSessions: r}).HandleMessage(controlFrame(t, "work_session_end", 1, "ended", "human_end"))
	assert.Equal(t, 1, control.endCount(), "End still ends the processes")
	result := server.lastResult(t)
	assert.Equal(t, controlResultFailed, result.Result)
	assert.Equal(t, "input_in_flight", result.Error)
}

func TestEndWithInputInFlightKeepsSurvivorsAndUnsupported(t *testing.T) {
	t.Run("survivors", func(t *testing.T) {
		r, server, control, _, _ := stalledSession(t)
		control.endErr = errProcessSurvivors
		(&ControlClient{workSessions: r}).HandleMessage(controlFrame(t, "work_session_end", 1, "ended", "human_end"))
		result := server.lastResult(t)
		assert.Equal(t, controlResultFailed, result.Result)
		assert.Equal(t, errorCodeSurvivors, result.Error, "processes left running outrank input in flight")
	})
	t.Run("unsupported", func(t *testing.T) {
		// A host that cannot observe its process trees end, as on Windows,
		// keeps reporting End unsupported.
		r, server, _, _, _ := stalledSession(t)
		r.processes = cancelProcessControl{}
		(&ControlClient{workSessions: r}).HandleMessage(controlFrame(t, "work_session_end", 1, "ended", "human_end"))
		result := server.lastResult(t)
		assert.Equal(t, controlResultUnsupported, result.Result)
		assert.Empty(t, result.Error)
	})
}

// teardownControl runs while End tears down the session's processes.
type teardownControl struct {
	*recordingControl
	during func()
}

func (c teardownControl) End(id string, owned OwnedWork) (ProcessEffect, error) {
	c.during()
	return c.recordingControl.End(id, owned)
}

// returnDuringTeardown makes the stalled write return while End tears down
// the session's processes, as it does once the terminal closes. Call it
// inside a synctest bubble.
func returnDuringTeardown(t *testing.T, r *WorkSessionRegistry, control *recordingControl, terminal *stalledTerminal) {
	t.Helper()
	r.mu.Lock()
	s := r.sessions[wsID]
	r.mu.Unlock()
	r.processes = teardownControl{recordingControl: control, during: func() {
		close(terminal.release)
		synctest.Wait()
		require.Zero(t, s.inputWrites.Load())
	}}
}

// settleEndedSession lets the ended session's inventory loop see its
// admission released and exit before the bubble closes. Register it before
// the session is admitted, so that it runs after the admission's cleanup.
func settleEndedSession(t *testing.T) {
	t.Cleanup(func() {
		time.Sleep(workSessionInventoryInterval)
		synctest.Wait()
	})
}

func TestEndConfirmsInputThatReturnsDuringTeardown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		settleEndedSession(t)
		r, server, control, _, terminal, released := stalledInput(t)
		<-released
		returnDuringTeardown(t, r, control, terminal)
		cc := &ControlClient{workSessions: r}
		frame := controlFrame(t, "work_session_end", 1, "ended", "human_end")

		cc.HandleMessage(frame)
		original := server.lastResult(t)
		assert.Equal(t, controlResultConfirmed, original.Result)
		assert.Empty(t, original.Error)

		cc.HandleMessage(frame)
		assert.Equal(t, 1, control.endCount(), "the duplicate End does not act again")
		assert.Equal(t, 2, server.resultCount())
		assert.Equal(t, original, server.lastResult(t), "the duplicate End replays the confirmed receipt")
	})
}

func TestEndReportsSurvivorsWhenInputReturnsDuringTeardown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		settleEndedSession(t)
		r, server, control, _, terminal, released := stalledInput(t)
		<-released
		control.endErr = errProcessSurvivors
		returnDuringTeardown(t, r, control, terminal)
		(&ControlClient{workSessions: r}).HandleMessage(controlFrame(t, "work_session_end", 1, "ended", "human_end"))
		result := server.lastResult(t)
		assert.Equal(t, controlResultFailed, result.Result)
		assert.Equal(t, errorCodeSurvivors, result.Error)
	})
}
