package runner

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPendingSudoKeepsOwnershipAcrossCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		am := newTestAuthManager()
		am.ctx = ctx
		am.pidToSessionMap[80] = &SessionInfo{PID: 80, Kind: TrackerKindWebsh, SessionID: "other"}
		const group = "/agent/command-a"
		finish := am.beginCommandStart(group)
		defer finish()
		unrelated := am.beginCommandStart("/agent/command-b")
		defer unrelated()

		started := time.Now()
		done := make(chan bool, 1)
		go func() {
			session, owned := am.lockSudoSession(am.sudoRequestContext(), sudoIdentity{group: group + "/worker", processUID: "4300", sid: 80, sidOK: true})
			am.mu.Unlock()
			assert.Nil(t, session)
			done <- owned
		}()
		synctest.Wait()
		require.Empty(t, done)
		cancel()
		assert.True(t, <-done)
		assert.Equal(t, time.Duration(0), time.Since(started))
	})
}

func TestPendingSudoDeadlineSurvivesUnrelatedPublications(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		const group = "/agent/command-a"
		finish := am.beginCommandStart(group)
		defer finish()

		started := time.Now()
		done := make(chan bool, 1)
		go func() {
			session, owned := am.lockSudoSession(am.sudoRequestContext(), sudoIdentity{group: group + "/worker", processUID: "4300"})
			am.mu.Unlock()
			assert.Nil(t, session)
			done <- owned
		}()
		for range 3 {
			other := am.beginCommandStart("/agent/command-b")
			time.Sleep(500 * time.Millisecond)
			other()
			synctest.Wait()
			require.Empty(t, done)
		}
		assert.True(t, <-done)
		assert.Equal(t, 2*time.Second, time.Since(started))
	})
}

func TestCommandGroupOwnershipOutlivesPIDRoute(t *testing.T) {
	am := newTestAuthManager()
	const group = "/agent/command-a"
	owner := &SessionInfo{PID: 70, Kind: TrackerKindCommand, CommandID: "command-a", groupPath: group}
	am.commandOwners = map[string]*SessionInfo{group: owner}
	am.pidToSessionMap[owner.PID] = owner

	for _, tc := range []struct {
		group string
		route *SessionInfo
		owned bool
	}{
		{group, owner, true},
		{group + "/worker/child", owner, true},
		{group + "-unrelated", nil, false},
	} {
		route, owned := am.sudoSessionLocked(sudoIdentity{group: tc.group, processUID: "4300"})
		assert.Same(t, tc.route, route)
		assert.Equal(t, tc.owned, owned)
	}

	am.RemovePIDCommandMapping(owner.PID, owner.CommandID)
	member := sudoIdentity{group: group + "/worker", processUID: "4300"}
	route, owned := am.sudoSessionLocked(member)
	assert.Nil(t, route)
	assert.True(t, owned)

	member.processUID = "0"
	route, owned = am.sudoSessionLocked(member)
	assert.Nil(t, route)
	assert.False(t, owned)

	delete(am.commandOwners, group)
	member.processUID = "4300"
	route, owned = am.sudoSessionLocked(member)
	assert.Nil(t, route)
	assert.False(t, owned)
}

func TestPendingSudoHonorsEarlierCallerDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		const group = "/agent/command-a"
		finish := am.beginCommandStart(group)
		defer finish()

		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer cancel()
		start := time.Now()
		session, owned := am.lockSudoSession(ctx, sudoIdentity{group: group + "/worker", processUID: "4300"})
		am.mu.Unlock()

		assert.Nil(t, session)
		assert.True(t, owned)
		assert.Equal(t, 250*time.Millisecond, time.Since(start))
	})
}

func TestPendingSudoRejectsReplacementPeerAfterPublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		const group = "/agent/command-a"
		finish := am.beginCommandStart(group)
		owner := &SessionInfo{PID: 42, groupPath: group}
		am.commandOwners = map[string]*SessionInfo{group: owner}

		valid := true
		done := make(chan bool, 1)
		go func() {
			session, owned := am.lockSudoSession(t.Context(), sudoIdentity{
				group: group + "/worker", processUID: "4300",
				validateGroup: func(string) bool { return valid },
			})
			am.mu.Unlock()
			assert.Nil(t, session)
			done <- owned
		}()
		synctest.Wait()
		am.mu.Lock()
		valid = false
		am.pidToSessionMap[owner.PID] = owner
		am.mu.Unlock()
		finish()

		assert.True(t, <-done)
	})
}

func TestPendingSudoEnforcementOnAuthSocket(t *testing.T) {
	for _, kind := range []string{"check_user", "sudo_approval"} {
		for _, tc := range []struct {
			name      string
			uid       string
			cancel    bool
			unmatched bool
		}{
			{name: "different UID times out", uid: "4300", unmatched: true},
			{name: "different UID cancels", uid: "4300", cancel: true, unmatched: true},
			{name: "unreadable UID cancels", cancel: true, unmatched: true},
			{name: "verified root keeps local policy", uid: "0", cancel: true},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					server := &fakeAlpacon{approvalBody: "{}"}
					am := newHoldTestManager(t, server)
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					am.ctx = ctx
					am.UpdateBlockLocalSudo(false)
					const group = "/agent/command-a"
					finish := am.beginCommandStart(group)
					defer finish()
					other := am.beginCommandStart("/agent/command-b")
					defer other()
					client, agent := net.Pipe()
					defer func() { _ = client.Close() }()
					go am.handleSudoRequestWithIdentity(agent, func(int, int, sudoPeerBinding) sudoIdentity {
						return sudoIdentity{group: group + "/worker", processUID: tc.uid}
					})
					req := SudoApprovalRequest{Type: kind, PID: 30, RequestID: "30", Username: "root"}
					body, err := json.Marshal(req)
					require.NoError(t, err)
					_, err = client.Write(body)
					require.NoError(t, err)
					synctest.Wait()
					if tc.cancel {
						cancel()
					}
					start := time.Now()
					response, err := io.ReadAll(client)
					require.NoError(t, err)
					if tc.cancel {
						assert.Zero(t, time.Since(start))
					} else {
						assert.Equal(t, 2*time.Second, time.Since(start))
					}
					assert.Empty(t, server.recorded())
					if kind == "check_user" {
						var check IsAlpconResponse
						require.NoError(t, json.Unmarshal(response, &check))
						assert.False(t, check.IsAlpconUser)
						assert.Equal(t, tc.unmatched, check.UnmatchedSession)
					} else {
						var approval SudoApprovalResponse
						require.NoError(t, json.Unmarshal(response, &approval))
						assert.Equal(t, !tc.unmatched, approval.Approved)
						if tc.unmatched {
							assert.Equal(t, "No Authority", approval.Reason)
						}
					}
				})
			})
		}
	}
}

func TestPublishedCommandRoutesSudoToOwningCommand(t *testing.T) {
	for _, checkFirst := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			server := &fakeAlpacon{approvalBody: "{}"}
			am := newHoldTestManager(t, server)
			const group = "/agent/owning-command"
			own := &SessionInfo{
				PID: 70, Kind: TrackerKindCommand, CommandID: "owning-command", groupPath: group,
				Requests: make(map[string]*SudoRequest),
			}
			am.commandOwners = map[string]*SessionInfo{group: own}
			publish := am.beginCommandStart(group)
			defer publish()
			finishOther := am.beginCommandStart("/agent/other-command")
			defer finishOther()
			resolve := func(int, int, sudoPeerBinding) sudoIdentity {
				return sudoIdentity{start: 10, group: group + "/worker/child", processUID: "4300",
					sid: own.PID, sidOK: true}
			}

			start := func(kind string) net.Conn {
				client, agent := net.Pipe()
				t.Cleanup(func() { _ = client.Close() })
				go am.handleSudoRequestWithIdentity(agent, resolve)
				req := holdTestRequest("30", false)
				req.Type = kind
				body, err := json.Marshal(req)
				require.NoError(t, err)
				_, err = client.Write(body)
				require.NoError(t, err)
				synctest.Wait()
				return client
			}
			read := func(conn net.Conn, response any) {
				payload, err := io.ReadAll(conn)
				require.NoError(t, err)
				require.NoError(t, json.Unmarshal(payload, response))
			}
			var approvalConn net.Conn
			var checkConn net.Conn
			if checkFirst {
				checkConn = start("check_user")
			} else {
				approvalConn = start("sudo_approval")
			}
			assert.Empty(t, server.recorded())
			am.mu.Lock()
			am.putSessionLocked(own.PID, own)
			am.mu.Unlock()
			publish()

			if checkFirst {
				var check IsAlpconResponse
				read(checkConn, &check)
				require.True(t, check.IsAlpconUser)
				assert.False(t, check.UnmatchedSession)
				approvalConn = start("sudo_approval")
			}
			synctest.Wait()
			posts := server.recorded()
			require.Len(t, posts, 1)
			assert.Equal(t, "/api/sudo/approval/", posts[0].path)
			assert.Equal(t, own.CommandID, posts[0].body["command_id"])
			assert.NotContains(t, posts[0].body, "session_id")
			nonce, ok := posts[0].body["approval_nonce"].(string)
			require.True(t, ok)
			verdict := make(chan error, 1)
			go func() {
				verdict <- am.HandleSudoApprovalResponse(SudoApprovalResponse{
					Type: "sudo_approval_response", RequestID: "30", ApprovalNonce: nonce,
					CommandID: own.CommandID, Approved: false, Reason: "Server denied",
				})
			}()
			var result SudoApprovalResponse
			read(approvalConn, &result)
			require.NoError(t, <-verdict)
			assert.False(t, result.Approved)
			assert.Equal(t, "Server denied", result.Reason)
		})
	}
}

func TestReleaseSudoWaitsForPublicationWithUnavailableGroup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		const leader = 70
		finish := am.beginCommandStart("/agent/starting")
		id := sudoIdentity{pid: 71, sid: leader, sidOK: true}
		result := make(chan *SessionInfo, 1)
		go func() {
			candidate, owned := am.lockSudoSession(t.Context(), id)
			route, _, _ := am.classifySudoRouteLocked(id.pid, id, candidate, owned)
			am.mu.Unlock()
			result <- route
		}()
		synctest.Wait()
		require.Empty(t, result, "the release lookup must wait for PID publication")

		owner := &SessionInfo{PID: leader, groupPath: "/agent/starting", Kind: TrackerKindCommand}
		am.mu.Lock()
		am.putSessionLocked(leader, owner)
		am.mu.Unlock()
		finish()
		assert.Same(t, owner, <-result)

		other := am.beginCommandStart("/agent/other")
		defer other()
		candidate, owned := am.lockSudoSession(t.Context(), id)
		route, _, _ := am.classifySudoRouteLocked(id.pid, id, candidate, owned)
		am.mu.Unlock()
		assert.Same(t, owner, route, "an existing release match never waits for placement")
	})
}
