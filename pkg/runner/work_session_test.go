package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	wsID       = "11111111-1111-4111-8111-111111111111"
	transition = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa%d"
)

var wsNow = time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC)

// fakeControlServer answers control-state reads and records posted results.
type fakeControlServer struct {
	mu      sync.Mutex
	state   WorkSessionSnapshot
	readErr error
	reads   int
	results []WorkSessionControlResult
}

func (s *fakeControlServer) read(_ context.Context, id string) (WorkSessionSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	if s.readErr != nil {
		return WorkSessionSnapshot{}, s.readErr
	}
	return s.state, nil
}

func (s *fakeControlServer) post(result WorkSessionControlResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.results = append(s.results, result)
}

func (s *fakeControlServer) set(state string, revision uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = WorkSessionSnapshot{State: state, Revision: protocol.Uint64String(revision), ExpiresAt: wsNow.Add(time.Hour)}
}

func (s *fakeControlServer) lastResult(t *testing.T) WorkSessionControlResult {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	require.NotEmpty(t, s.results)
	return s.results[len(s.results)-1]
}

func (s *fakeControlServer) resultCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.results)
}

func newTestRegistry(server *fakeControlServer) *WorkSessionRegistry {
	r := newWorkSessionRegistry(server.read, server.post)
	r.now = func() time.Time { return wsNow }
	return r
}

func attribution(revision uint64) protocol.WorkSession {
	return protocol.WorkSession{ID: wsID, Revision: revision, ExpiresAt: wsNow.Add(time.Hour)}
}

func controlFrame(t *testing.T, kind string, revision uint64, state, reason string) []byte {
	t.Helper()
	frame, err := json.Marshal(map[string]any{
		"query": "control",
		"data": map[string]any{
			"type":             kind,
			"protocol_version": 1,
			"client_id":        "server-1",
			"work_session_id":  wsID,
			"transition_id":    fmt.Sprintf(transition, revision),
			"revision":         fmt.Sprint(revision),
			"state":            state,
			"expires_at":       wsNow.Add(time.Hour).Format(time.RFC3339),
			"reason":           reason,
		},
	})
	require.NoError(t, err)
	return frame
}

func pauseFrame(t *testing.T, revision uint64) []byte {
	return controlFrame(t, "work_session_pause", revision, "paused", "critical_deny")
}

func resumeFrame(t *testing.T, revision uint64) []byte {
	return controlFrame(t, "work_session_resume", revision, "active", "human_resume")
}

func TestAdmitReadsControlStateBeforeTheFirstCommand(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)

	release, err := r.admit(context.Background(), attribution(0), "cmd-1")
	require.NoError(t, err)
	assert.Equal(t, 1, server.reads)
	commands, _ := r.owned(wsID)
	assert.Equal(t, []string{"cmd-1"}, commands)

	release()
	commands, _ = r.owned(wsID)
	assert.Empty(t, commands)
}

func TestAdmitStartsNothingWhenControlStateCannotBeRead(t *testing.T) {
	server := &fakeControlServer{readErr: errWorkSessionNotFound}
	r := newTestRegistry(server)

	_, err := r.admit(context.Background(), attribution(0), "cmd-1")
	require.ErrorIs(t, err, errWorkSessionStateUnknown)
	commands, _ := r.owned(wsID)
	assert.Empty(t, commands)
}

func TestPauseFencesNewCommandsAndResumeLiftsTheFence(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	cc := &ControlClient{workSessions: r}

	cc.HandleMessage(pauseFrame(t, 1))
	paused := server.lastResult(t)
	assert.Equal(t, "work_session_control_result", paused.Type)
	assert.Equal(t, wsID, paused.WorkSessionID)
	assert.Equal(t, fmt.Sprintf(transition, 1), paused.TransitionID)
	assert.Equal(t, protocol.Uint64String(1), paused.Revision)
	assert.Equal(t, workSessionPaused, paused.State)
	assert.Equal(t, controlResultConfirmed, paused.Result)
	assert.Equal(t, uint32(0), paused.AffectedTrees, "a pause signals no process")
	assert.Equal(t, wsNow.Format(time.RFC3339Nano), paused.ObservedAt)

	_, err := r.admit(context.Background(), attribution(1), "cmd-1")
	require.ErrorIs(t, err, errWorkSessionPaused)
	assert.Equal(t, 0, server.reads, "an applied pause is authoritative; no read is needed to refuse")

	cc.HandleMessage(resumeFrame(t, 2))
	assert.Equal(t, workSessionActive, server.lastResult(t).State)

	release, err := r.admit(context.Background(), attribution(2), "cmd-2")
	require.NoError(t, err)
	release()
}

func TestOnlyTheHighestRevisionApplies(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	cc := &ControlClient{workSessions: r}

	cc.HandleMessage(pauseFrame(t, 3))
	cc.HandleMessage(resumeFrame(t, 2))

	assert.Equal(t, 1, server.resultCount(), "a lower revision is ignored")
	_, err := r.admit(context.Background(), attribution(3), "cmd-1")
	assert.ErrorIs(t, err, errWorkSessionPaused)
}

func TestDuplicateControlPostsTheResultAgain(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	cc := &ControlClient{workSessions: r}

	cc.HandleMessage(pauseFrame(t, 1))
	first := server.lastResult(t)
	cc.HandleMessage(pauseFrame(t, 1))

	require.Equal(t, 2, server.resultCount())
	assert.Equal(t, first, server.lastResult(t))
}

func TestConflictingPayloadForOneRevisionFailsClosed(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	cc := &ControlClient{workSessions: r}

	cc.HandleMessage(pauseFrame(t, 1))
	conflicting := controlFrame(t, "work_session_resume", 1, "active", "human_resume")
	cc.HandleMessage(conflicting)

	result := server.lastResult(t)
	assert.Equal(t, controlResultFailed, result.Result)
	assert.Equal(t, "conflict", result.Error)

	server.readErr = errors.New("unreachable")
	_, err := r.admit(context.Background(), attribution(1), "cmd-1")
	assert.Error(t, err, "a conflict leaves the session unknown until the server is read")
}

func TestCommandAheadOfTheAppliedRevisionReconciles(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	cc := &ControlClient{workSessions: r}

	cc.HandleMessage(pauseFrame(t, 1))
	server.set(workSessionActive, 2) // the resume was not delivered yet

	release, err := r.admit(context.Background(), attribution(2), "cmd-1")
	require.NoError(t, err)
	assert.Equal(t, 1, server.reads)
	release()
}

func TestNewerCommandRefusalAfterLastRead(t *testing.T) {
	for _, state := range []string{workSessionActive, workSessionPaused} {
		for _, lastFailed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/lastFailed=%t", state, lastFailed), func(t *testing.T) {
				server := &fakeControlServer{}
				server.set(state, 1)
				r := newTestRegistry(server)
				require.NoError(t, r.reconcile(t.Context(), wsID))
				reads := 0
				r.readState = func(context.Context, string) (WorkSessionSnapshot, error) {
					reads++
					if (reads == 2) == lastFailed {
						return WorkSessionSnapshot{}, errors.New("unavailable")
					}
					return server.state, nil
				}
				release, err := r.admit(t.Context(), attribution(2), "pending")
				want := errWorkSessionStale
				if lastFailed {
					want = errWorkSessionStateUnknown
				} else if state == workSessionPaused {
					want = errWorkSessionPaused
				}
				require.ErrorIs(t, err, want)
				assert.Nil(t, release)
				assert.Equal(t, 2, reads)
			})
		}
	}
}

func TestCommandBehindTheAppliedRevisionIsRefused(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 4)
	r := newTestRegistry(server)

	_, err := r.admit(context.Background(), attribution(3), "cmd-1")
	assert.ErrorIs(t, err, errWorkSessionStale)
}

func TestExpiredSessionIsRefused(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)

	expired := attribution(0)
	expired.ExpiresAt = wsNow
	server.state.ExpiresAt = wsNow
	_, err := r.admit(context.Background(), expired, "cmd-1")
	assert.ErrorIs(t, err, errWorkSessionExpired)
}

func TestShutdownStopsInputAndStartsButKeepsSudoReplies(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)
	release, err := r.admit(context.Background(), attribution(0), "cmd-open")
	require.NoError(t, err)
	defer release()
	binding := &workSessionBinding{registry: r, attribution: attribution(0)}
	token, ok := binding.inputToken()
	require.True(t, ok)
	fence := binding.sudoFence()
	require.NotNil(t, fence)

	(&ControlClient{workSessions: r}).StopWork()

	assert.False(t, binding.inputAllowed())
	_, ok = binding.inputToken()
	assert.False(t, ok)
	finish, ok := binding.beginInput(context.Background(), token)
	finish()
	assert.False(t, ok, "input queued before shutdown must not be written")
	_, err = binding.beginProcessStart()
	assert.ErrorIs(t, err, errWorkSessionStateUnknown)
	assert.NoError(t, fence.Err())
}

func TestTerminalInputFollowsTheFence(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)
	cc := &ControlClient{workSessions: r}

	release, err := r.admit(context.Background(), attribution(0), "cmd-open")
	require.NoError(t, err)
	unregister := r.registerTerminal(wsID, "websh-1", "cmd-open")
	release() // the openpty command finishes; the terminal stays indexed
	_, terminals := r.owned(wsID)
	assert.Equal(t, []string{"cmd-open"}, terminals)
	assert.True(t, r.inputAllowed(wsID))

	cc.HandleMessage(pauseFrame(t, 1))
	assert.False(t, r.inputAllowed(wsID))

	cc.HandleMessage(resumeFrame(t, 2))
	assert.True(t, r.inputAllowed(wsID))

	unregister()
	_, terminals = r.owned(wsID)
	assert.Empty(t, terminals)
}

func TestReconnectFencesUntilTheServerIsRead(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)

	release, err := r.admit(context.Background(), attribution(0), "cmd-open")
	require.NoError(t, err)
	defer release()

	server.readErr = errors.New("unreachable")
	r.reconcileAll(context.Background())
	assert.False(t, r.inputAllowed(wsID), "a failed read leaves the session fenced")

	server.readErr = nil
	server.set(workSessionPaused, 1)
	r.reconcileAll(context.Background())
	assert.False(t, r.inputAllowed(wsID))

	server.set(workSessionActive, 2)
	r.reconcileAll(context.Background())
	assert.True(t, r.inputAllowed(wsID))
}

func TestEndIsTerminalAndReportsItsProcessEffectHonestly(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	cc := &ControlClient{workSessions: r}

	cc.HandleMessage(controlFrame(t, "work_session_end", 2, "ended", "human_end"))
	ended := server.lastResult(t)
	assert.Equal(t, workSessionEnded, ended.State)
	assert.Equal(t, controlResultUnsupported, ended.Result, "process termination is not built yet")

	cc.HandleMessage(resumeFrame(t, 3))
	assert.Equal(t, controlResultFailed, server.lastResult(t).Result)
	_, err := r.admit(context.Background(), attribution(3), "cmd-1")
	assert.ErrorIs(t, err, errWorkSessionEnded)
	assert.False(t, r.inputAllowed(wsID))
}

func TestStopProcessesAppliesOnlyToThePausedRevision(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	cc := &ControlClient{workSessions: r}
	stop := func(revision uint64) []byte {
		frame, err := json.Marshal(map[string]any{"query": "control", "data": map[string]any{
			"type": "work_session_stop_processes", "protocol_version": 1, "client_id": "server-1",
			"work_session_id": wsID, "action_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "revision": fmt.Sprint(revision),
		}})
		require.NoError(t, err)
		return frame
	}

	cc.HandleMessage(stop(1))
	stale := server.lastResult(t)
	assert.Equal(t, controlResultFailed, stale.Result)
	assert.Equal(t, "stale", stale.Error)
	assert.Equal(t, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", stale.ActionID)
	assert.Empty(t, stale.TransitionID)

	cc.HandleMessage(pauseFrame(t, 1))
	cc.HandleMessage(stop(1))
	assert.Equal(t, controlResultUnsupported, server.lastResult(t).Result)
}

// contextDispatcher records the context each command ran with.
type contextDispatcher struct {
	ctxs []context.Context
}

func (d *contextDispatcher) Execute(ctx context.Context, _ string, _ *common.CommandArgs) (int, string, error) {
	d.ctxs = append(d.ctxs, ctx)
	return 0, "ok", nil
}

func (d *contextDispatcher) HasHandler(string) bool { return true }

func governedCommand(revision uint64) protocol.Command {
	return protocol.Command{
		Shell:                "system",
		Line:                 "id",
		WorkSessionID:        wsID,
		WorkSessionRevision:  protocol.Uint64String(revision),
		WorkSessionExpiresAt: wsNow.Add(time.Hour).Format(time.RFC3339),
	}
}

func TestCommandRunnerRefusesAPausedSessionsCommand(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	(&ControlClient{workSessions: r}).HandleMessage(pauseFrame(t, 1))
	dispatcher := &contextDispatcher{}
	cr := NewCommandRunner(nil, nil, governedCommand(1), protocol.CommandData{}, dispatcher)
	cr.workSessions = r

	require.NoError(t, cr.Run(context.Background()))
	assert.Empty(t, dispatcher.ctxs, "a paused session's command must never reach execution")
}

func TestCommandRunnerRunsAnActiveSessionsCommandBound(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)
	dispatcher := &contextDispatcher{}
	cr := NewCommandRunner(nil, nil, governedCommand(0), protocol.CommandData{}, dispatcher)
	cr.workSessions = r

	require.NoError(t, cr.Run(context.Background()))
	require.Len(t, dispatcher.ctxs, 1)
	binding := workSessionFromContext(dispatcher.ctxs[0])
	require.NotNil(t, binding)
	assert.Equal(t, wsID, binding.attribution.ID)
}

func TestCommandRunnerFailsClosedWithoutARegistry(t *testing.T) {
	dispatcher := &contextDispatcher{}
	cr := NewCommandRunner(nil, nil, governedCommand(0), protocol.CommandData{}, dispatcher)

	require.NoError(t, cr.Run(context.Background()))
	assert.Empty(t, dispatcher.ctxs)
}

func TestCapabilitiesAlwaysAdvertised(t *testing.T) {
	assert.Contains(t, agentCapabilities(), "work_session_control_v1")
	assert.Contains(t, agentCapabilities(), "webftp_multipart")
}

func TestControlStateReadUsesAgentAuthAndFailsClosedOnNotFound(t *testing.T) {
	var gotPath, gotAuth string
	status := http.StatusOK
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		gotPath, gotAuth = req.URL.Path, req.Header.Get("Authorization")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"work_session_id":"` + wsID + `","state":"paused","revision":"4","expires_at":"2026-11-18T10:00:00Z"}`))
	}))
	defer origin.Close()
	session := &scheduler.Session{BaseURL: origin.URL, Authorization: `id="server-1", key="k"`, Client: origin.Client()}

	snapshot, err := readWorkSessionControlState(context.Background(), session, wsID)
	require.NoError(t, err)
	assert.Equal(t, "/api/work-sessions/sessions/"+wsID+"/control-state/", gotPath)
	assert.Equal(t, `id="server-1", key="k"`, gotAuth)
	assert.Equal(t, WorkSessionSnapshot{State: workSessionPaused, Revision: 4, ExpiresAt: time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)}, snapshot)

	status = http.StatusNotFound
	_, err = readWorkSessionControlState(context.Background(), session, wsID)
	assert.ErrorIs(t, err, errWorkSessionNotFound)

	_, err = readWorkSessionControlState(context.Background(), session, "../../servers")
	assert.Error(t, err)
}

func TestControlStateReadParsesEndProcesses(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"state":"ended","revision":"4","expires_at":"2026-11-18T10:00:00Z","end_processes":false}`))
	}))
	defer origin.Close()
	session := &scheduler.Session{BaseURL: origin.URL, Authorization: `id="server-1", key="k"`, Client: origin.Client()}

	snapshot, err := readWorkSessionControlState(context.Background(), session, wsID)
	require.NoError(t, err)
	require.NotNil(t, snapshot.EndProcesses)
	assert.False(t, *snapshot.EndProcesses)
}

func TestControlResultWireShape(t *testing.T) {
	encoded, err := json.Marshal(WorkSessionControlResult{
		Type: "work_session_control_result", WorkSessionID: wsID, TransitionID: "t", Revision: 18446744073709551615,
		State: workSessionPaused, Result: controlResultConfirmed, ObservedAt: "2026-11-18T09:00:00Z", Survivors: []WorkSessionSurvivor{},
	})
	require.NoError(t, err)
	assert.JSONEq(t, `{"type":"work_session_control_result","work_session_id":"`+wsID+`","transition_id":"t",
		"revision":"18446744073709551615","state":"paused","result":"confirmed","observed_at":"2026-11-18T09:00:00Z",
		"affected_trees":0,"survivors":[]}`, string(encoded))
}

// recordingControl records the process actions it is asked for and answers
// each End with the next queued effect.
type recordingControl struct {
	mu         sync.Mutex
	ends       []OwnedWork
	endEffects []ProcessEffect
	endErr     error
	stopErr    error
}

func (c *recordingControl) Stop(string, OwnedWork) (ProcessEffect, error) {
	return ProcessEffect{}, c.stopErr
}

func (c *recordingControl) Continue(string, OwnedWork) (ProcessEffect, error) {
	return ProcessEffect{}, nil
}

func (c *recordingControl) End(_ string, owned OwnedWork) (ProcessEffect, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ends = append(c.ends, owned)
	var effect ProcessEffect
	if len(c.endEffects) > 0 {
		effect, c.endEffects = c.endEffects[0], c.endEffects[1:]
	}
	return effect, c.endErr
}

func (c *recordingControl) endCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.ends)
}

func TestReconcileToEndedEndsTheOwnedProcesses(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)
	control := &recordingControl{endEffects: []ProcessEffect{{AffectedTrees: 1}}}
	r.processes = control
	cc := &ControlClient{workSessions: r}

	release, err := r.admit(context.Background(), attribution(0), "cmd-1")
	require.NoError(t, err)
	defer release()

	// The End was missed while the control socket was down.
	server.set(workSessionEnded, 2)
	r.reconcileAll(context.Background())
	require.Eventually(t, func() bool { return control.endCount() == 1 }, time.Second, 5*time.Millisecond,
		"a session the server reports ended has its processes ended")
	assert.Equal(t, []string{"cmd-1"}, control.ends[0].Commands)

	// The server resends the End until it gets a receipt.
	cc.HandleMessage(controlFrame(t, "work_session_end", 2, "ended", "human_end"))
	ended := server.lastResult(t)
	assert.Equal(t, workSessionEnded, ended.State)
	assert.Equal(t, controlResultConfirmed, ended.Result)
	assert.Empty(t, ended.Error)
	assert.Equal(t, uint32(1), ended.AffectedTrees, "the receipt counts what the reconciled End reached")
}

// reconcileToEnded admits one command, then reconciles the session to an
// ended state carrying endProcesses (nil leaves the field out).
func reconcileToEnded(t *testing.T, endProcesses *bool) (*WorkSessionRegistry, *recordingControl, *fakeControlServer) {
	t.Helper()
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	r := newTestRegistry(server)
	control := &recordingControl{endEffects: []ProcessEffect{{AffectedTrees: 1}}}
	r.processes = control

	release, err := r.admit(context.Background(), attribution(0), "cmd-1")
	require.NoError(t, err)
	t.Cleanup(release)

	server.set(workSessionEnded, 2)
	server.mu.Lock()
	server.state.EndProcesses = endProcesses
	server.mu.Unlock()
	require.NoError(t, r.reconcile(context.Background(), wsID))
	return r, control, server
}

func TestReconcileToEndedWithEndProcessesEndsThem(t *testing.T) {
	endProcesses := true
	_, control, _ := reconcileToEnded(t, &endProcesses)

	require.Eventually(t, func() bool { return control.endCount() == 1 }, time.Second, 5*time.Millisecond)
	assert.Equal(t, []string{"cmd-1"}, control.ends[0].Commands)
}

func TestReconcileToEndedWithoutEndProcessesOnlyFences(t *testing.T) {
	endProcesses := false
	r, control, server := reconcileToEnded(t, &endProcesses)

	_, err := r.admit(context.Background(), attribution(2), "cmd-2")
	assert.ErrorIs(t, err, errWorkSessionEnded, "the terminal fence still applies")
	assert.False(t, r.inputAllowed(wsID))
	assert.Never(t, func() bool { return control.endCount() > 0 }, 50*time.Millisecond, 5*time.Millisecond,
		"the processes keep running")
	commands, _ := r.owned(wsID)
	assert.Equal(t, []string{"cmd-1"}, commands, "the running command stays owned")

	// A later End still ends them.
	cc := &ControlClient{workSessions: r}
	cc.HandleMessage(controlFrame(t, "work_session_end", 3, "ended", "expired"))
	assert.Equal(t, 1, control.endCount())
	assert.Equal(t, controlResultConfirmed, server.lastResult(t).Result)
}

func TestReconcileToEndedWithoutTheFieldEndsThem(t *testing.T) {
	// A server that predates end_processes leaves it out.
	_, control, _ := reconcileToEnded(t, nil)

	require.Eventually(t, func() bool { return control.endCount() == 1 }, time.Second, 5*time.Millisecond)
}

func TestResentEndReturnsTheOriginalReceipt(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	survivor := WorkSessionSurvivor{CommandID: "cmd-1", PID: 4242, PGID: 4242}
	control := &recordingControl{endEffects: []ProcessEffect{
		{AffectedTrees: 1, Survivors: []WorkSessionSurvivor{survivor}},
	}, endErr: errProcessSurvivors}
	r.processes = control
	r.sessionAlive = func(OwnedSession) bool { return true }
	cc := &ControlClient{workSessions: r}
	r.trackProcess(wsID, ownedKindCommand, "cmd-1", 4242)
	end := controlFrame(t, "work_session_end", 2, "ended", "human_end")
	cc.HandleMessage(end)
	original := server.lastResult(t)
	require.Equal(t, []WorkSessionSurvivor{survivor}, original.Survivors)
	require.Equal(t, controlResultFailed, original.Result)
	require.Equal(t, errorCodeSurvivors, original.Error)
	control.mu.Lock()
	control.endErr = nil
	control.mu.Unlock()
	for range 2 {
		cc.HandleMessage(end)
		assert.Equal(t, 1, control.endCount())
		assert.Equal(t, original, server.lastResult(t))
	}
}

func TestResentOlderEndReturnsTheOriginalReceipt(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	survivor := WorkSessionSurvivor{CommandID: "cmd-1", PID: 4242, PGID: 4242}
	control := &recordingControl{
		endEffects: []ProcessEffect{{AffectedTrees: 1, Survivors: []WorkSessionSurvivor{survivor}}},
		endErr:     errProcessSurvivors,
	}
	r.processes = control
	r.sessionAlive = func(OwnedSession) bool { return true }
	r.trackProcess(wsID, ownedKindCommand, "cmd-1", 4242)
	cc := &ControlClient{workSessions: r}
	cc.HandleMessage(pauseFrame(t, 3))
	end := controlFrame(t, "work_session_end", 2, workSessionEnded, "human_end")
	cc.HandleMessage(end)
	original := server.lastResult(t)
	require.Equal(t, controlResultFailed, original.Result)
	require.Equal(t, errorCodeSurvivors, original.Error)
	cc.HandleMessage(end)
	assert.Equal(t, 1, control.endCount())
	assert.Equal(t, original, server.lastResult(t))
}

func TestStaleStopOnAnUntrackedSessionReportsAValidState(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	cc := &ControlClient{workSessions: r}

	cc.HandleMessage(stopProcessesFrame(t, 1))
	stale := server.lastResult(t)
	assert.Equal(t, controlResultFailed, stale.Result)
	assert.Equal(t, "stale", stale.Error)
	assert.Contains(t, []string{workSessionActive, workSessionPaused, workSessionEnded}, stale.State)
}

func TestRepeatedUntrackedStopDoesNotCreateRecord(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	cc := &ControlClient{workSessions: r}
	frame := stopProcessesFrame(t, 1)
	for range 2 {
		cc.HandleMessage(frame)
		result := server.lastResult(t)
		assert.Equal(t, "stale", result.Error)
		r.mu.Lock()
		_, tracked := r.sessions[wsID]
		r.mu.Unlock()
		assert.False(t, tracked)
	}
	assert.Equal(t, 2, server.resultCount())
	server.mu.Lock()
	defer server.mu.Unlock()
	assert.Zero(t, server.reads)
}

func TestProcessActionErrorIsAShortCode(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	long := errors.New(strings.Repeat("operation not permitted; ", 10))
	r.processes = &recordingControl{
		stopErr: errors.Join(long, errProcessSurvivors),
		endErr:  long,
	}
	cc := &ControlClient{workSessions: r}

	cc.HandleMessage(pauseFrame(t, 1))
	cc.HandleMessage(stopProcessesFrame(t, 1))
	stop := server.lastResult(t)
	assert.Equal(t, controlResultFailed, stop.Result)
	assert.Equal(t, "survivors", stop.Error)

	cc.HandleMessage(controlFrame(t, "work_session_end", 2, "ended", "human_end"))
	end := server.lastResult(t)
	assert.Equal(t, controlResultFailed, end.Result)
	assert.Equal(t, "process_control_failed", end.Error)
}

// frameWithoutExpiry is a control frame for a session that has no expiry:
// the server leaves expires_at out.
func frameWithoutExpiry(t *testing.T, kind string, revision uint64, state string) []byte {
	t.Helper()
	frame, err := json.Marshal(map[string]any{"query": "control", "data": map[string]any{
		"type": kind, "protocol_version": 1, "client_id": "server-1", "work_session_id": wsID,
		"transition_id": fmt.Sprintf(transition, revision), "revision": fmt.Sprint(revision),
		"state": state, "reason": "human_end",
	}})
	require.NoError(t, err)
	return frame
}

func TestControlWithoutExpiryApplies(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	control := &recordingControl{}
	r.processes = control
	cc := &ControlClient{workSessions: r}

	cc.HandleMessage(frameWithoutExpiry(t, "work_session_pause", 1, workSessionPaused))
	assert.Equal(t, controlResultConfirmed, server.lastResult(t).Result)
	cc.HandleMessage(frameWithoutExpiry(t, "work_session_resume", 2, workSessionActive))
	assert.Equal(t, controlResultConfirmed, server.lastResult(t).Result)
	assert.True(t, r.inputAllowed(wsID), "a session without expiry never expires")

	cc.HandleMessage(frameWithoutExpiry(t, "work_session_end", 3, workSessionEnded))
	assert.Equal(t, controlResultConfirmed, server.lastResult(t).Result)
	assert.Equal(t, 1, control.endCount(), "an End without expiry still ends the processes")
}

func TestEndWithAMalformedExpiryStillEnds(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	control := &recordingControl{}
	r.processes = control
	cc := &ControlClient{workSessions: r}

	frame, err := json.Marshal(map[string]any{"query": "control", "data": map[string]any{
		"type": "work_session_end", "protocol_version": 1, "client_id": "server-1", "work_session_id": wsID,
		"transition_id": fmt.Sprintf(transition, 1), "revision": "1", "state": workSessionEnded, "expires_at": "soon",
	}})
	require.NoError(t, err)
	cc.HandleMessage(frame)
	assert.Equal(t, 1, control.endCount())
	_, err = r.admit(context.Background(), attribution(1), "cmd-1")
	assert.ErrorIs(t, err, errWorkSessionEnded)
}

func TestCommandOfASessionWithoutExpiryIsAdmitted(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 0)
	server.state.ExpiresAt = time.Time{}
	r := newTestRegistry(server)
	dispatcher := &contextDispatcher{}
	command := governedCommand(0)
	command.WorkSessionExpiresAt = ""
	cr := NewCommandRunner(nil, nil, command, protocol.CommandData{}, dispatcher)
	cr.workSessions = r

	require.NoError(t, cr.Run(context.Background()))
	assert.Len(t, dispatcher.ctxs, 1)
}

func TestEndedSessionsAreForgottenOnceTornDown(t *testing.T) {
	server := &fakeControlServer{}
	r := newTestRegistry(server)
	r.processes = &recordingControl{}
	cc := &ControlClient{workSessions: r}

	for i := range workSessionEndedLimit + 10 {
		id := fmt.Sprintf("11111111-1111-4111-8111-%012d", i)
		frame, err := json.Marshal(map[string]any{"query": "control", "data": map[string]any{
			"type": "work_session_end", "protocol_version": 1, "client_id": "server-1", "work_session_id": id,
			"transition_id": fmt.Sprintf(transition, 1), "revision": "1", "state": workSessionEnded,
		}})
		require.NoError(t, err)
		cc.HandleMessage(frame)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	assert.LessOrEqual(t, len(r.sessions), workSessionEndedLimit)
}

func TestEndedSessionStaysFencedAfterItIsForgotten(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionEnded, 1)
	r := newTestRegistry(server)
	r.processes = &recordingControl{}

	_, err := r.admit(context.Background(), attribution(1), "cmd-1")
	assert.ErrorIs(t, err, errWorkSessionEnded)
}

func TestWorkSessionCommandReferences(t *testing.T) {
	r := newTestRegistry(&fakeControlServer{})
	ws := attribution(7)
	session := r.session(ws.ID)
	session.known, session.state, session.revision = true, workSessionActive, 7
	releaseFirst, err := r.admit(context.Background(), ws, "c1")
	require.NoError(t, err)
	releaseSecond, err := r.admit(context.Background(), ws, "c1")
	require.NoError(t, err)
	releaseSecond()
	assert.Equal(t, []uint64{ws.Revision}, session.commands["c1"])
	releaseFirst()
	assert.NotContains(t, session.commands, "c1")
}

func TestExtendedSessionDeadline(t *testing.T) {
	for _, operation := range []string{"command", "input", "sudo", "message"} {
		t.Run(operation, func(t *testing.T) {
			server := &fakeControlServer{}
			server.set(workSessionActive, 1)
			r := newTestRegistry(server)
			ws := attribution(1)
			release, err := r.admit(t.Context(), ws, "original")
			require.NoError(t, err)
			defer release()
			binding := &workSessionBinding{registry: r, attribution: ws}
			server.state.ExpiresAt = ws.ExpiresAt.Add(time.Hour)
			r.now = func() time.Time { return ws.ExpiresAt }
			switch operation {
			case "command", "message":
				next := ws
				next.ExpiresAt = time.Time{}
				if operation == "message" {
					next.ExpiresAt = server.state.ExpiresAt
				}
				done, err := r.admit(t.Context(), next, "next")
				require.NoError(t, err)
				done()
			case "input":
				_, allowed := binding.inputToken()
				require.True(t, allowed)
			case "sudo":
				require.NotNil(t, binding.sudoFence())
			}
		})
	}
}

func TestConcurrentSudoSharesExpiryRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeControlServer{}
		server.set(workSessionActive, 1)
		r := newTestRegistry(server)
		ws := attribution(1)
		release, err := r.admit(t.Context(), ws, "original")
		require.NoError(t, err)
		defer release()
		r.now = func() time.Time { return ws.ExpiresAt }
		server.state.ExpiresAt = ws.ExpiresAt.Add(time.Hour)
		binding := &workSessionBinding{registry: r, attribution: ws}
		finish := make(chan struct{})
		r.readState = func(ctx context.Context, id string) (WorkSessionSnapshot, error) {
			<-finish
			return server.read(ctx, id)
		}
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				assert.NotNil(t, binding.sudoFence())
			})
		}
		synctest.Wait()
		close(finish)
		wg.Wait()
		assert.Equal(t, 2, server.reads)
	})
}

func TestActiveMessageExtendsQueuedInputAndSudo(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 1)
	r := newTestRegistry(server)
	ws := attribution(1)
	release, err := r.admit(t.Context(), ws, "original")
	require.NoError(t, err)
	defer release()
	binding := &workSessionBinding{registry: r, attribution: ws}
	token, ok := binding.inputToken()
	require.True(t, ok)
	fence := binding.sudoFence()
	require.NotNil(t, fence)

	next := ws
	next.ExpiresAt = ws.ExpiresAt.Add(time.Hour)
	done, err := r.admit(t.Context(), next, "extended")
	require.NoError(t, err)
	defer done()
	r.now = func() time.Time { return ws.ExpiresAt }
	finish, err := binding.beginProcessStart()
	require.NoError(t, err)
	finish()
	unlock, allowed := binding.beginInput(t.Context(), token)
	require.True(t, allowed)
	unlock()
	deadline, unregister, valid := binding.registerSudoAttempt(fence, &sudoAffirmativeAttempt{})
	require.True(t, valid)
	unregister()
	assert.Equal(t, next.ExpiresAt, deadline)
	assert.Equal(t, 1, server.reads)
	r.now = func() time.Time { return next.ExpiresAt }
	assert.Nil(t, binding.sudoFence())
}

func TestExpiredInputReadCooldown(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed=%t", failed), func(t *testing.T) {
			server := &fakeControlServer{}
			server.set(workSessionActive, 1)
			r := newTestRegistry(server)
			ws := attribution(1)
			done, err := r.admit(t.Context(), ws, "original")
			require.NoError(t, err)
			defer done()
			now := ws.ExpiresAt
			r.now = func() time.Time { return now }
			b := &workSessionBinding{r, ws}
			if failed {
				server.readErr = errors.New("unavailable")
			}
			for range 50 {
				require.False(t, b.inputAllowed())
			}
			require.Equal(t, 2, server.reads)
			now = now.Add(5 * time.Second)
			require.False(t, b.inputAllowed())
			require.Equal(t, 3, server.reads)
			server.readErr = nil
			ws.ExpiresAt = now.Add(time.Hour)
			server.state.ExpiresAt = ws.ExpiresAt
			release, err := r.admit(t.Context(), ws, "extended")
			require.NoError(t, err)
			defer release()
			require.True(t, b.inputAllowed())
			require.Equal(t, 4, server.reads)
		})
	}
}

func TestExpiryReadSurvivesFirstCallerCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeControlServer{}
		server.set(workSessionActive, 1)
		r := newTestRegistry(server)
		ws := attribution(1)
		done, err := r.admit(t.Context(), ws, "original")
		require.NoError(t, err)
		defer done()
		r.now = func() time.Time { return ws.ExpiresAt }
		started, finish := make(chan struct{}), make(chan struct{})
		r.readState = func(ctx context.Context, _ string) (WorkSessionSnapshot, error) {
			close(started)
			select {
			case <-finish:
				return WorkSessionSnapshot{State: workSessionActive, Revision: 1, ExpiresAt: ws.ExpiresAt.Add(time.Hour)}, nil
			case <-ctx.Done():
				return WorkSessionSnapshot{}, ctx.Err()
			}
		}
		first, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- r.refreshExpired(first, ws.ID) }()
		<-started
		allowed := make(chan bool, 1)
		go func() { allowed <- (&workSessionBinding{r, ws}).inputAllowed() }()
		synctest.Wait()
		cancel()
		require.ErrorIs(t, <-result, context.Canceled)
		close(finish)
		require.True(t, <-allowed)
	})
}

func TestDelayedDeadlineCannotReopenSession(t *testing.T) {
	for _, outcome := range []string{"expired", "revoked", "paused", "ended", "new revision"} {
		t.Run(outcome, func(t *testing.T) {
			server := &fakeControlServer{}
			server.set(workSessionActive, 1)
			r := newTestRegistry(server)
			ws := attribution(1)
			release, err := r.admit(t.Context(), ws, "original")
			require.NoError(t, err)
			defer release()
			r.now = func() time.Time { return wsNow.Add(time.Hour) }
			want := errWorkSessionExpired
			switch outcome {
			case "revoked":
				server.readErr = errors.New("forbidden")
			case "paused":
				want = errWorkSessionPaused
				server.set(workSessionPaused, 2)
			case "ended":
				want = errWorkSessionEnded
				server.set(workSessionEnded, 2)
			case "new revision":
				want = errWorkSessionStale
				server.set(workSessionActive, 2)
			}
			ws.ExpiresAt = ws.ExpiresAt.Add(time.Hour)
			_, err = r.admit(t.Context(), ws, "delayed")
			require.ErrorIs(t, err, want)
			require.Equal(t, 2, server.reads)
		})
	}
}

func TestAdmissionAfterRefresh(t *testing.T) {
	for _, outcome := range []string{"active", "paused", "unknown"} {
		for _, newer := range []bool{false, true} {
			t.Run(fmt.Sprintf("reconnect/%s/newer=%t", outcome, newer), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) { checkAdmissionRefresh(t, outcome, "reconnect", true, newer) })
			})
		}
	}
	for _, outcome := range []string{"unchanged", "extended", "ended", "error", "timeout"} {
		for _, state := range []string{"read", "extended", "paused", "ended", "expired", "unknown"} {
			for _, joined := range []bool{false, true} {
				for _, behind := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s/joined=%t/behind=%t", outcome, state, joined, behind), func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) { checkAdmissionRefresh(t, outcome, state, joined, behind) })
					})
				}
			}
		}
	}
}

func checkAdmissionRefresh(t *testing.T, outcome, state string, joined, behind bool) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 1)
	r := newTestRegistry(server)
	ws := attribution(1)
	done, err := r.admit(t.Context(), ws, "original")
	require.NoError(t, err)
	defer done()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if s := r.sessions[ws.ID]; s != nil && s.stopInventory != nil {
			close(s.stopInventory)
			s.stopInventory = nil
		}
	}()
	now := ws.ExpiresAt
	r.now = func() time.Time { return now }
	ws.ExpiresAt = now.Add(time.Hour)
	if behind {
		ws.Revision++
	}
	finish := make(chan struct{})
	reads := 0
	r.readState = func(ctx context.Context, _ string) (WorkSessionSnapshot, error) {
		reads++
		snapshot := server.state
		if reads > 1 {
			snapshot.ExpiresAt, snapshot.Revision = ws.ExpiresAt, protocol.Uint64String(ws.Revision)
			return snapshot, nil
		}
		if outcome == "timeout" {
			<-ctx.Done()
			return WorkSessionSnapshot{}, ctx.Err()
		}
		<-finish
		switch outcome {
		case "active":
			snapshot.Revision = protocol.Uint64String(ws.Revision)
			snapshot.ExpiresAt = now.Add(-time.Second)
		case "error", "unknown":
			return WorkSessionSnapshot{}, errors.New("unavailable")
		case "paused", "ended":
			snapshot.State = outcome
		case "extended":
			snapshot.ExpiresAt = ws.ExpiresAt
		}
		return snapshot, nil
	}
	if state == "reconnect" {
		r.invalidateAll()
		go func() { _ = r.reconcile(t.Context(), ws.ID) }()
		synctest.Wait()
	} else if joined {
		go func() { _ = r.refreshExpired(t.Context(), ws.ID) }()
		synctest.Wait()
	}
	results := make(chan error, 2)
	for _, id := range []string{"first", "second"} {
		go func() {
			release, err := r.admit(t.Context(), ws, id)
			if release != nil {
				release()
			}
			results <- err
		}()
		synctest.Wait()
	}
	if state == "unknown" {
		r.invalidateAll()
	} else if state != "read" && state != "reconnect" {
		snapshot := WorkSessionSnapshot{State: workSessionActive, Revision: protocol.Uint64String(ws.Revision), ExpiresAt: ws.ExpiresAt}
		switch state {
		case "paused", "ended":
			snapshot.State = state
		case "expired":
			snapshot.ExpiresAt = now
		}
		r.mu.Lock()
		r.applySnapshot(ws.ID, r.sessions[ws.ID], snapshot)
		r.mu.Unlock()
	}
	close(finish)
	waitExpired := outcome == "timeout" && (!joined || !behind)
	var want error
	switch {
	case waitExpired && state == "unknown":
		want = errWorkSessionStateUnknown
	case waitExpired && (state == "expired" || state == "read" && !behind):
		want = errWorkSessionExpired
	case waitExpired && state == "read":
		want = errWorkSessionStateUnknown
	case state == "ended" || state == "read" && outcome == "ended":
		want = errWorkSessionEnded
	case state == "paused" || state == "reconnect" && outcome == "paused" && !behind:
		want = errWorkSessionPaused
	case state == "read" && !joined && !behind && outcome != "extended":
		want = errWorkSessionExpired
	}
	for range 2 {
		require.ErrorIs(t, <-results, want)
	}
	if state == "reconnect" {
		release, err := r.admit(t.Context(), ws, "later")
		require.ErrorIs(t, err, want)
		if release != nil {
			release()
		}
	}
	synctest.Wait()
	if want != nil || state == "extended" || state == "read" && outcome == "extended" && !behind {
		require.Equal(t, 1, reads)
	} else {
		require.Equal(t, 2, reads)
	}
}

func TestTerminalClosedDuringExpiryRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeControlServer{}
		server.set(workSessionActive, 1)
		r := newTestRegistry(server)
		ws := attribution(1)
		release, err := r.admit(t.Context(), ws, "original")
		require.NoError(t, err)
		closeTerminal := r.registerTerminalAt(ws, "terminal", "original")
		release()
		r.now = func() time.Time { return ws.ExpiresAt }
		finish := make(chan struct{})
		r.readState = func(context.Context, string) (WorkSessionSnapshot, error) {
			<-finish
			return WorkSessionSnapshot{State: workSessionActive, Revision: 1, ExpiresAt: ws.ExpiresAt.Add(time.Hour)}, nil
		}
		allowed := make(chan bool, 1)
		go func() { allowed <- (&workSessionBinding{r, ws}).inputAllowed() }()
		synctest.Wait()
		closeTerminal()
		close(finish)
		require.False(t, <-allowed)
		require.Empty(t, r.sessions)
	})
}

func TestExpiryWaitBoundDuringCleanup(t *testing.T) {
	server := &fakeControlServer{}
	server.set(workSessionActive, 1)
	r := newTestRegistry(server)
	ws := attribution(1)
	done, err := r.admit(t.Context(), ws, "original")
	require.NoError(t, err)
	defer done()
	r.now = func() time.Time { return ws.ExpiresAt }
	r.actions.Lock()
	defer r.actions.Unlock()
	result := make(chan error, 1)
	go func() { result <- r.refreshExpired(t.Context(), ws.ID) }()
	// A real mutex wait prevents a synctest clock from advancing.
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(4 * time.Second):
		t.Fatal("expiry check waited for the cleanup lock")
	}
}

func TestRepeatedCommandDeadlineDuringCooldown(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed=%t", failed), func(t *testing.T) {
			server := &fakeControlServer{}
			server.set(workSessionActive, 1)
			r := newTestRegistry(server)
			ws := attribution(1)
			done, err := r.admit(t.Context(), ws, "original")
			require.NoError(t, err)
			defer done()
			now := ws.ExpiresAt
			r.now = func() time.Time { return now }
			if failed {
				server.readErr = errors.New("unavailable")
			}
			for _, offset := range []time.Duration{0, time.Hour, 2 * time.Hour} {
				ws.ExpiresAt = now.Add(offset)
				before := server.reads
				for range 3 {
					_, err := r.admit(t.Context(), ws, "pending")
					assert.ErrorIs(t, err, errWorkSessionExpired)
				}
				assert.Equal(t, before+1, server.reads)
			}
		})
	}
}

func TestIdleExpiredCommandCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeControlServer{}
		server.set(workSessionActive, 1)
		server.state.ExpiresAt = time.Now()
		r := newTestRegistry(server)
		r.now = time.Now
		ws := attribution(1)
		ws.ExpiresAt = r.now().Add(time.Hour)
		for range 3 {
			_, err := r.admit(t.Context(), ws, "pending")
			require.ErrorIs(t, err, errWorkSessionExpired)
			require.Equal(t, 2, server.reads, "one initial read and one confirmation across all calls")
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		require.Empty(t, r.sessions)
	})
}
