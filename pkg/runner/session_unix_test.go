//go:build !windows

package runner

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionID_CurrentProcess(t *testing.T) {
	sid, ok := sessionID(os.Getpid())
	require.True(t, ok, "expected a valid sid for the current process")
	require.Positive(t, sid, "expected a valid sid for the current process")
}

func TestSessionID_InvalidPID(t *testing.T) {
	// pid 0 would make getsid report the caller's (Alpamon's) own session; we
	// reject it up front so a bogus request can never match Alpamon's session.
	_, ok := sessionID(0)
	assert.False(t, ok, "expected ok=false for pid 0")
	_, ok = sessionID(-1)
	assert.False(t, ok, "expected ok=false for negative pid")
}

func startSessionLeader(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}

func TestResolveSessionEvent_GivenIndirectMatch_WhenResolved_ThenOnlyAReusedLeaderEmits(t *testing.T) {
	child := startSessionLeader(t).Process.Pid
	for name, leader := range map[string]int{"session id": child, "ancestor": os.Getpid()} {
		for _, reused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reused=%t", name, reused), func(t *testing.T) {
				am := newTestAuthManager()
				am.AddPIDSessionMapping(leader, &SessionInfo{SessionID: "sess-1"})
				require.NotZero(t, am.pidToSessionMap[leader].leaderStart)
				if reused {
					am.pidToSessionMap[leader].leaderStart++
				}

				// The reported parent is untracked, so only the leader under test can match.
				_, emit := am.resolveSessionEvent(SessionEventRequest{PID: child, PPID: 712345, Username: "alice", Service: "su"})

				assert.Equal(t, reused, emit)
			})
		}
	}
}

func TestResolveSessionEvent_GivenReusedSessionLeader_WhenAnotherKeyIsTracked_ThenEventIsSuppressed(t *testing.T) {
	child := startSessionLeader(t).Process.Pid
	const parent = 712345 // not an ancestor of child, so only the reported parent pid can match it
	for name, tracked := range map[string]int{"parent": parent, "ancestor": os.Getpid()} {
		t.Run(name, func(t *testing.T) {
			am := newTestAuthManager()
			am.AddPIDSessionMapping(child, &SessionInfo{SessionID: "stale"})
			require.NotZero(t, am.pidToSessionMap[child].leaderStart)
			am.pidToSessionMap[child].leaderStart++
			am.AddPIDSessionMapping(tracked, &SessionInfo{SessionID: "sess-1"})

			_, emit := am.resolveSessionEvent(SessionEventRequest{PID: child, PPID: parent, Username: "alice", Service: "su"})

			assert.False(t, emit)
			assert.True(t, am.pidToSessionMap[child].leaderReused, "the stale entry must not be what suppressed the event")
		})
	}
}

func TestResolveSessionEvent_GivenTrackedLeader_WhenItHasExited_ThenEventIsSuppressed(t *testing.T) {
	leader := startSessionLeader(t)
	pid := leader.Process.Pid
	am := newTestAuthManager()
	am.AddPIDSessionMapping(pid, &SessionInfo{SessionID: "sess-1"})
	require.NotZero(t, am.pidToSessionMap[pid].leaderStart)
	require.NoError(t, leader.Process.Kill())
	_ = leader.Wait()

	_, emit := am.resolveSessionEvent(SessionEventRequest{PID: 712345, PPID: pid, Username: "alice", Service: "su"})

	assert.False(t, emit)
}
