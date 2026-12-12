package runner

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const otherWSID = "22222222-2222-4222-8222-222222222222"

// blockingEndControl holds the first End until release is closed.
type blockingEndControl struct {
	recordingControl
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *blockingEndControl) End(id string, owned OwnedWork) (ProcessEffect, error) {
	first := false
	c.once.Do(func() { first = true; close(c.started) })
	if first {
		<-c.release
	}
	return c.recordingControl.End(id, owned)
}

func newBlockingEndRegistry(t *testing.T) (*WorkSessionRegistry, *blockingEndControl, *fakeControlServer) {
	t.Helper()
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)
	control := &blockingEndControl{
		recordingControl: recordingControl{endEffects: []ProcessEffect{{AffectedTrees: 1}}},
		started:          make(chan struct{}),
		release:          make(chan struct{}),
	}
	r.processes = control
	release, err := r.admit(context.Background(), attribution(0), "cmd-1")
	require.NoError(t, err)
	t.Cleanup(release)
	return r, control, server
}

func TestEndDoesNotBlockAnotherSessionsStart(t *testing.T) {
	r, control, server := newBlockingEndRegistry(t)
	other := protocol.WorkSession{ID: otherWSID, ExpiresAt: wsNow.Add(time.Hour)}
	releaseOther, err := r.admit(context.Background(), other, "cmd-other")
	require.NoError(t, err)
	defer releaseOther()

	ended := make(chan struct{})
	go func() {
		(&ControlClient{workSessions: r}).HandleMessage(controlFrame(t, "work_session_end", 1, "ended", "human_end"))
		close(ended)
	}()
	<-control.started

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
	case <-time.After(time.Second):
		assert.Fail(t, "another session's start waited for End's process termination")
	}
	refused := make(chan error, 1)
	go func() {
		_, err := (&workSessionBinding{registry: r, attribution: attribution(1)}).beginProcessStart()
		refused <- err
	}()
	select {
	case err := <-refused:
		assert.Error(t, err, "the ended session refuses a start while its End runs")
	case <-time.After(time.Second):
		assert.Fail(t, "the ended session's own start waited for End's process termination")
	}

	close(control.release)
	<-ended
	result := server.lastResult(t)
	assert.Equal(t, workSessionEnded, result.State)
	assert.Equal(t, controlResultConfirmed, result.Result)
	assert.Equal(t, uint32(1), result.AffectedTrees)
}

func TestDuplicateEndDuringAnEndReplaysItsReceipt(t *testing.T) {
	r, control, server := newBlockingEndRegistry(t)
	cc := &ControlClient{workSessions: r}
	frame := controlFrame(t, "work_session_end", 1, "ended", "human_end")

	var wg sync.WaitGroup
	wg.Go(func() { cc.HandleMessage(frame) })
	<-control.started
	wg.Go(func() { cc.HandleMessage(frame) })
	time.Sleep(50 * time.Millisecond)
	assert.Zero(t, server.resultCount(), "the duplicate waits for the receipt instead of answering first")
	close(control.release)
	wg.Wait()

	assert.Equal(t, 1, control.endCount(), "the duplicate End does not act again")
	require.Equal(t, 2, server.resultCount())
	server.mu.Lock()
	defer server.mu.Unlock()
	assert.Equal(t, server.results[0], server.results[1])
	assert.Equal(t, uint32(1), server.results[1].AffectedTrees)
}

func TestEndReceiptSurvivesANewerSnapshot(t *testing.T) {
	r, control, server := newBlockingEndRegistry(t)
	cc := &ControlClient{workSessions: r}
	frame := controlFrame(t, "work_session_end", 1, "ended", "human_end")

	ended := make(chan struct{})
	go func() { cc.HandleMessage(frame); close(ended) }()
	<-control.started
	// The server moves on while the End is still ending processes.
	server.set(workSessionEnded, 3)
	require.NoError(t, r.reconcile(context.Background(), wsID))
	close(control.release)
	<-ended
	original := server.lastResult(t)

	cc.HandleMessage(frame)
	assert.Equal(t, 1, control.endCount(), "the duplicate End does not act again")
	assert.Equal(t, original, server.lastResult(t))
	assert.Equal(t, uint32(1), server.lastResult(t).AffectedTrees)
}

func TestRetentionKeepsAnEndInFlight(t *testing.T) {
	r, control, server := newBlockingEndRegistry(t)
	cc := &ControlClient{workSessions: r}
	frame := controlFrame(t, "work_session_end", 1, "ended", "human_end")

	ended := make(chan struct{})
	go func() { cc.HandleMessage(frame); close(ended) }()
	<-control.started
	// The command releases while its End is still ending processes, and the
	// in-flight End is the oldest ended session when others push past the
	// retention limit.
	r.releaseWork(wsID, ownedKindCommand, "cmd-1", 0)
	r.mu.Lock()
	for i := range workSessionEndedLimit + 1 {
		id := fmt.Sprintf("33333333-3333-4333-8333-%012d", i)
		s := r.session(id)
		s.state, s.known, s.hasState = workSessionEnded, true, true
		r.markEnded(id)
	}
	_, retained := r.sessions[wsID]
	r.mu.Unlock()
	assert.True(t, retained, "an End still ending processes is not evicted")

	close(control.release)
	<-ended
	original := server.lastResult(t)
	cc.HandleMessage(frame)
	assert.Equal(t, 1, control.endCount(), "the duplicate End replays the receipt")
	assert.Equal(t, original, server.lastResult(t))
}

func TestReconciledEndFollowsInFlightPause(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)
	control := &recordingControl{}
	r.processes = control
	release, err := r.admit(context.Background(), attribution(0), "cmd-1")
	require.NoError(t, err)
	defer release()
	binding := &workSessionBinding{registry: r, attribution: attribution(0)}
	token, _ := binding.inputToken()
	releaseInput, allowed := binding.beginInput(t.Context(), token)
	require.True(t, allowed)

	// The Pause waits at the input fence after releasing the action lock.
	paused := make(chan struct{})
	go func() { (&ControlClient{workSessions: r}).HandleMessage(pauseFrame(t, 1)); close(paused) }()
	require.Eventually(t, func() bool {
		if !r.actions.TryLock() {
			return false
		}
		if r.inputAllowed(wsID) {
			r.actions.Unlock()
			return false
		}
		return true
	}, time.Second, time.Millisecond)
	// Reconciliation applies an ended snapshot, and its End waits for the
	// action lock while the Pause stores its receipt.
	r.mu.Lock()
	s := r.sessions[wsID]
	r.applySnapshot(wsID, s, WorkSessionSnapshot{State: workSessionEnded, Revision: 2, ExpiresAt: wsNow.Add(time.Hour)})
	r.mu.Unlock()
	releaseInput()
	<-paused
	r.actions.Unlock()

	assert.Eventually(t, func() bool { return control.endCount() == 1 }, time.Second, time.Millisecond,
		"a Pause receipt is not proof that End ran")
}

func TestRetentionKeepsAnEndAppliedAtTheLimit(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	control := &recordingControl{endEffects: []ProcessEffect{{AffectedTrees: 1}}}
	r.processes = control
	cc := &ControlClient{workSessions: r}
	// Every older ended session still owns work, so none can be evicted.
	r.mu.Lock()
	for i := range workSessionEndedLimit {
		id := fmt.Sprintf("44444444-4444-4444-8444-%012d", i)
		older := r.session(id)
		older.state, older.known, older.hasState = workSessionEnded, true, true
		older.commands["cmd"] = []uint64{older.revision}
		r.markEnded(id)
	}
	r.mu.Unlock()

	frame := controlFrame(t, "work_session_end", 1, "ended", "human_end")
	cc.HandleMessage(frame)
	original := server.lastResult(t)
	cc.HandleMessage(frame)
	assert.Equal(t, 1, control.endCount(), "the resent End finds the receipt")
	assert.Equal(t, original, server.lastResult(t))
	assert.Equal(t, uint32(1), server.lastResult(t).AffectedTrees)
}
