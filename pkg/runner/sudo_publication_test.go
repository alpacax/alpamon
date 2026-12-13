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
			stop      bool
			unmatched bool
		}{
			{name: "different UID during shutdown", uid: "4300", cancel: true, stop: true, unmatched: true},
			{name: "different UID times out", uid: "4300", unmatched: true},
			{name: "different UID cancels", uid: "4300", cancel: true, unmatched: true},
			{name: "unreadable UID cancels", cancel: true, unmatched: true},
			{name: "verified root keeps local policy", uid: "0"},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					server := &fakeAlpacon{approvalBody: "{}"}
					am := newHoldTestManager(t, server)
					am.systemdGroup = "/agent"
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					am.ctx = ctx
					am.UpdateBlockLocalSudo(false)
					const group = "/agent/alpamon-command-a"
					am.commandOwners = map[string]*SessionInfo{group: {groupPath: group}}
					finish := am.beginCommandStart(group)
					defer finish()
					other := am.beginCommandStart("/agent/command-b")
					defer other()
					client, agent := net.Pipe()
					defer func() { _ = client.Close() }()
					go am.handleSudoRequestWithIdentity(agent, func(int, int, sudoPeerBinding) sudoIdentity {
						return sudoIdentity{group: group + "/worker", processUID: tc.uid, validate: func() bool { return true }}
					})
					req := SudoApprovalRequest{Type: kind, PID: 30, RequestID: "30", Username: "root"}
					body, err := json.Marshal(req)
					require.NoError(t, err)
					_, err = client.Write(body)
					require.NoError(t, err)
					synctest.Wait()
					if tc.stop {
						am.mu.Lock()
						am.sudoStopped = true
						am.mu.Unlock()
					}
					if tc.cancel {
						cancel()
					}
					start := time.Now()
					response, err := io.ReadAll(client)
					require.NoError(t, err)
					if tc.cancel || tc.uid == "0" {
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
	testPublishedCommandRoutesSudo(t, false)
}

func TestCommandPublishedBeforeWaitRoutesSudoToOwningCommand(t *testing.T) {
	testPublishedCommandRoutesSudo(t, true)
}

func testPublishedCommandRoutesSudo(t *testing.T, beforeWait bool) {
	t.Helper()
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
			register := func() {
				am.mu.Lock()
				am.putSessionLocked(own.PID, own)
				am.mu.Unlock()
				publish()
			}
			published := false
			resolve := func(int, int, sudoPeerBinding) sudoIdentity {
				if beforeWait && !published {
					published = true
					register()
				}
				return sudoIdentity{start: 10, group: group + "/worker/child", processUID: "4300",
					sid: own.PID, sidOK: true}
			}

			start := func(kind string) net.Conn {
				client, agent := net.Pipe()
				t.Cleanup(func() { _ = client.Close() })
				go am.handleSudoRequestWithIdentity(agent, resolve, func(int) (int, bool) { return own.PID, true })
				req := holdTestRequest("30", false)
				req.Type = kind
				req.PPID = 1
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
			kind := "sudo_approval"
			if checkFirst {
				kind = "check_user"
			}
			early := start(kind)
			if !beforeWait {
				assert.Empty(t, server.recorded())
				register()
			}
			approvalConn := early
			if checkFirst {
				var check IsAlpconResponse
				read(early, &check)
				assert.True(t, check.IsAlpconUser)
				assert.False(t, check.UnmatchedSession)
				assert.Empty(t, server.recorded())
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

func TestSudoUnrelatedPendingStartMatchesRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		finish := am.beginCommandStart("/agent/starting")
		defer finish()
		id := sudoIdentity{pid: 71, sid: 70, sidOK: true}
		start := time.Now()
		candidate, owned := am.lockSudoSession(t.Context(), id)
		am.mu.Unlock()
		assert.Nil(t, candidate)
		assert.False(t, owned)
		assert.Equal(t, start, time.Now(), "an unavailable group must not wait on an unrelated start")
	})
}

func TestSudoReleaseSnapshotSurvivesObservationAndWait(t *testing.T) {
	for _, scenario := range []string{"miss then published", "owner removed", "owner replaced", "owner unchanged"} {
		t.Run(scenario, func(t *testing.T) {
			am := newTestAuthManager()
			const leader = 70
			owner := &SessionInfo{PID: leader, SessionID: "original"}
			if scenario != "miss then published" {
				am.AddPIDSessionMapping(leader, owner)
			}
			resolve := func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
				switch scenario {
				case "miss then published":
					am.AddPIDSessionMapping(leader, owner)
				case "owner removed":
					am.RemovePIDSessionMapping(leader)
				case "owner replaced":
					am.AddPIDSessionMapping(leader, &SessionInfo{PID: leader, SessionID: "replacement"})
				}
				return sudoIdentity{pid: pid, sid: leader, sidOK: true, parent: parent}
			}
			_, route, managed, _, aborted := am.selectSudoRequest(
				t.Context(), 71, 1, sudoPeerBinding{}, resolve, []func(int) (int, bool){func(int) (int, bool) { return leader, true }},
			)
			am.mu.Unlock()
			assert.False(t, aborted)
			switch scenario {
			case "owner unchanged", "miss then published":
				assert.Same(t, owner, route)
				assert.True(t, managed)
			default:
				assert.Nil(t, route)
				assert.True(t, managed)
			}
		})
	}
}

func TestSudoDelayedOwnerEnrichmentDoesNotChangeReplacement(t *testing.T) {
	am := newTestAuthManager()
	const leader = 70
	owner := &SessionInfo{PID: leader, SessionID: "original", groupPath: "/placed"}
	am.pidToSessionMap[leader] = owner
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		am.enrichSudoOwner(leader, owner, func(int) (uint64, bool) {
			close(started)
			<-release
			return 99, false
		})
	}()
	<-started
	replacement := &SessionInfo{PID: leader, SessionID: "replacement"}
	am.AddPIDSessionMapping(leader, replacement)
	close(release)
	<-finished
	assert.Same(t, replacement, am.pidToSessionMap[leader])
	assert.Zero(t, replacement.processStart)
	assert.Zero(t, owner.processStart)
}

func TestSudoInvalidPeerNeverGetsLocalApproval(t *testing.T) {
	for _, block := range []bool{false, true} {
		am := newTestAuthManager()
		am.peerCreds = func(net.Conn) (peerCred, error) { return peerCred{skipPIDCheck: true}, nil }
		am.UpdateBlockLocalSudo(block)
		client, agent := net.Pipe()
		go am.handleSudoRequestWithIdentity(agent, func(int, int, sudoPeerBinding) sudoIdentity {
			return sudoIdentity{invalid: true}
		})
		require.NoError(t, json.NewEncoder(client).Encode(SudoApprovalRequest{
			Type: "sudo_approval", PID: 30, RequestID: "30",
		}))
		data, err := io.ReadAll(client)
		_ = client.Close()
		require.NoError(t, err)
		var verdict SudoApprovalResponse
		require.NoError(t, json.Unmarshal(data, &verdict))
		assert.False(t, verdict.Approved)
	}
}

func TestSudoUnplacedPublicationMatchesRelease(t *testing.T) {
	for _, launcher := range []string{"command", "placement fallback", "Websh"} {
		t.Run(launcher, func(t *testing.T) {
			am := newTestAuthManager()
			const pid = 70
			var owner *SessionInfo
			switch launcher {
			case "command":
				owner = am.addPIDCommandMapping(pid, "command", "alice", "")
			case "placement fallback":
				am.registerStartedCommand(pid, "command", "alice", "/unavailable")
				owner = am.pidToSessionMap[pid]
			case "Websh":
				owner = &SessionInfo{PID: pid, SessionID: "websh"}
				am.AddPIDSessionMapping(pid, owner)
			}
			require.NotNil(t, owner)
			assert.Empty(t, owner.groupPath)
			assert.Zero(t, owner.processStart)

			// The release PID entry must already be visible while optional
			// observation is held, without gating an unrelated lookup.
			observing, continueObservation := make(chan struct{}), make(chan struct{})
			done := make(chan *SessionInfo, 1)
			go func() {
				_, route, _, _, _ := am.selectSudoRequest(t.Context(), 71, pid, sudoPeerBinding{},
					func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
						close(observing)
						<-continueObservation
						return sudoIdentity{pid: pid, parent: parent}
					}, []func(int) (int, bool){func(int) (int, bool) { return 0, false }})
				am.mu.Unlock()
				done <- route
			}()
			<-observing
			_, unrelated, managed, _, _ := am.selectSudoRequest(t.Context(), 72, 1, sudoPeerBinding{},
				func(int, int, sudoPeerBinding) sudoIdentity { return sudoIdentity{} }, nil)
			am.mu.Unlock()
			assert.Nil(t, unrelated)
			assert.False(t, managed)
			close(continueObservation)
			assert.Same(t, owner, <-done)
		})
	}
}

func TestSudoUnavailableEvidenceAloneMatchesRelease(t *testing.T) {
	for _, scenario := range []string{"stat missing", "SID changes", "parent changes", "generation uncertain", "owner start unfilled"} {
		t.Run(scenario, func(t *testing.T) {
			am := newTestAuthManager()
			const pid, leader = 71, 70
			owner := &SessionInfo{PID: leader, groupPath: "/placed"}
			if scenario != "owner start unfilled" {
				owner.processStart = 10
			}
			am.pidToSessionMap[leader] = owner
			resolve := func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
				id := sudoIdentity{pid: pid, parent: parent, group: "/placed", start: 20}
				switch scenario {
				case "SID changes":
					id.sid, id.sidOK = 72, true
				case "parent changes":
					id.parent = 72
				case "stat missing":
					id.start = 0
				case "generation uncertain":
					id.validateGroup = func(string) bool { return false }
				}
				return id
			}
			_, route, managed, _, aborted := am.selectSudoRequest(t.Context(), pid, leader, sudoPeerBinding{},
				resolve, []func(int) (int, bool){func(int) (int, bool) { return 0, false }})
			am.mu.Unlock()
			assert.False(t, aborted)
			assert.True(t, managed)
			assert.Same(t, owner, route)
		})
	}
}
