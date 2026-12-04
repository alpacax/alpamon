package runner

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckedSudoApproval(t *testing.T) {
	for _, tc := range []struct {
		name         string
		check, end   bool
		replace      bool
		delay        time.Duration
		wantApproved bool
	}{
		{name: "session ended", check: true, end: true},
		{name: "session live", check: true, wantApproved: true},
		{name: "no prior check", end: true, wantApproved: true},
		{name: "delayed live session", check: true, delay: time.Hour, wantApproved: true},
		{name: "delayed ended session", check: true, end: true, delay: time.Hour},
		{name: "session replaced", check: true, end: true, replace: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &fakeAlpacon{approvalBody: "{}"}
				am := newHoldTestManager(t, server)
				am.UpdateBlockLocalSudo(false)
				am.pidToSessionMap[holdTestPPID].groupPath = "/agent/websh"
				req := holdTestRequest(strconv.Itoa(os.Getpid()), false)
				if tc.check {
					req.Type = "check_user"
					client, _ := startPAMClient(t, am, req)
					var classification map[string]any
					require.NoError(t, json.Unmarshal([]byte(client.output(t)), &classification))
					require.Equal(t, true, classification["is_alpacon_user"])
					assert.NotContains(t, classification, "unmatched_session")
				}
				if tc.end {
					am.RemovePIDSessionMapping(holdTestPPID)
				}
				if tc.replace {
					am.AddPIDSessionMapping(holdTestPPID, &SessionInfo{SessionID: "replacement", Username: req.Username})
				}
				time.Sleep(tc.delay)
				req.Type = "sudo_approval"
				client, _ := startPAMClient(t, am, req)
				synctest.Wait()
				posts := server.postsTo("/sudo-approval/")
				if tc.end {
					if !assert.Empty(t, posts) {
						require.NoError(t, am.HandleSudoApprovalResponse(SudoApprovalResponse{RequestID: req.RequestID, SessionID: "replacement"}))
					}
				} else {
					require.Len(t, posts, 1)
					assert.Equal(t, "/api/websh/sessions/"+holdTestSession+"/sudo-approval/", posts[0].path)
					require.NoError(t, am.HandleSudoApprovalResponse(serverVerdict(req, true, "")))
				}
				var result SudoApprovalResponse
				require.NoError(t, json.Unmarshal([]byte(client.output(t)), &result))
				assert.Equal(t, tc.wantApproved, result.Approved)
				if tc.check {
					am.RemovePIDSessionMapping(holdTestPPID)
					retry, _ := startPAMClient(t, am, req)
					var repeated SudoApprovalResponse
					require.NoError(t, json.Unmarshal([]byte(retry.output(t)), &repeated))
					assert.False(t, repeated.Approved)
				}
			})
		})
	}
}

func TestCheckedSudoProcessIdentityAndCapacity(t *testing.T) {
	am := newTestAuthManager()
	lookup := func(int) (uint64, bool) { return 10, false }
	owner := &SessionInfo{}
	require.False(t, am.rememberCheckedSudoLocked(1, 0, owner, lookup))
	for pid := 1; pid <= maxCheckedSudoPerOwner; pid++ {
		require.True(t, am.rememberCheckedSudoLocked(pid, 10, owner, lookup))
	}
	require.False(t, am.rememberCheckedSudoLocked(maxCheckedSudo+1, 20, owner, lookup))
	other := &SessionInfo{}
	require.True(t, am.rememberCheckedSudoLocked(maxCheckedSudo+1, 20, other, lookup))
	for pid := maxCheckedSudoPerOwner + 1; pid < maxCheckedSudo; pid++ {
		require.True(t, am.rememberCheckedSudoLocked(pid, 10, &SessionInfo{}, lookup))
	}
	unreadable := func(int) (uint64, bool) { return 0, false }
	assert.False(t, am.rememberCheckedSudoLocked(maxCheckedSudo+2, 20, other, unreadable))
	absent := func(pid int) (uint64, bool) {
		if pid == 1 {
			return 0, true
		}
		return am.checkedSudo[pid].start, false
	}
	assert.False(t, am.rememberCheckedSudoLocked(maxCheckedSudo+2, 20, owner, absent))
	assert.Contains(t, am.checkedSudo, 1)
	assert.Len(t, am.checkedSudo, maxCheckedSudo)
	assert.Nil(t, am.checkedSudoOwnerLocked(3, 0))
	assert.Same(t, owner, am.checkedSudoOwnerLocked(3, 10))
	assert.Nil(t, am.checkedSudoOwnerLocked(3, 20))
	assert.Same(t, owner, am.checkedSudoOwnerLocked(3, 10))
}

func TestSudoRememberedOwnershipAfterReadFailure(t *testing.T) {
	const pid = 30
	const start = 42
	for _, positive := range []bool{false, true} {
		am := newTestAuthManager()
		owner := &SessionInfo{PID: 10, groupPath: "/agent/cmd"}
		am.commandOwners = map[string]*SessionInfo{owner.groupPath: owner}
		lookup := func(int) (uint64, bool) { return start, false }
		require.True(t, am.rememberSudoOwnerLocked(pid, start, owner, positive, nil, lookup))
		unreadable := sudoIdentity{start: start, peerState: func() sudoPeerState { return sudoPeerUnknown }}
		resolve := func(int, int, sudoPeerBinding) sudoIdentity { return unreadable }
		_, route, owned, _, _ := am.selectSudoRequest(t.Context(), pid, 1, sudoPeerBinding{}, resolve, nil)
		am.mu.Unlock()
		assert.Nil(t, route)
		assert.True(t, owned)
		delete(am.commandOwners, owner.groupPath)
		_, route, owned, _, _ = am.selectSudoRequest(t.Context(), pid, 1, sudoPeerBinding{}, resolve, nil)
		am.mu.Unlock()
		assert.Nil(t, route)
		assert.Equal(t, positive, owned)
	}
}

func TestCheckedSudoWitnessDistinguishesSameTickReplacement(t *testing.T) {
	am := newTestAuthManager()
	const pid, start = 30, 42
	old, replacement := &SessionInfo{}, &SessionInfo{}
	lookup := func(int) (uint64, bool) { return start, false }
	live, released := sudoPeerLive, false
	retain := func() (sudoPeerWitness, bool) {
		return sudoPeerWitness{
			state:   func() sudoPeerState { return live },
			release: func() { released = true },
		}, true
	}
	require.True(t, am.rememberSudoOwnerLocked(pid, start, old, true, retain, lookup))
	live = sudoPeerGone
	require.True(t, am.rememberCheckedSudoLocked(pid, start, replacement, lookup))
	assert.True(t, released)
	assert.Same(t, replacement, am.checkedSudoOwnerLocked(pid, start))
}
