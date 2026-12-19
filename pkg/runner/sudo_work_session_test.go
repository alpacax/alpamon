package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlacedSudoRouteAndVerdictAfterPause(t *testing.T) {
	for _, verdictAlreadyTaken := range []bool{false, true} {
		t.Run(map[bool]string{false: "late verdict", true: "delivery waiting to write"}[verdictAlreadyTaken], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				registry := newWorkSessionRegistry(nil, nil)
				s := registry.session("work")
				s.known = true
				s.state = workSessionActive
				binding := &workSessionBinding{registry: registry, attribution: protocol.WorkSession{ID: "work"}}
				am := newTestAuthManager()
				const leader = 43
				owner := &SessionInfo{PID: leader, groupPath: "/agent/command", workSession: binding}
				am.pidToSessionMap[leader] = owner
				id := sudoIdentity{parent: leader}
				resolve := func(int, int, sudoPeerBinding) sudoIdentity { return id }
				_, route, managed, fence, _ := am.selectSudoRequest(t.Context(), 44, leader, sudoPeerBinding{}, resolve, nil)
				am.mu.Unlock()
				require.Same(t, owner, route)
				require.True(t, managed)
				require.NotNil(t, fence)

				local, remote := net.Pipe()
				defer func() { _ = local.Close() }()
				req := newSudoRequest(remote, SudoApprovalRequest{RequestID: "44"})
				req.workSession, req.fence = binding, fence
				result := make(chan error, 1)
				deliver := func() {
					result <- am.deliverVerdict(req, SudoApprovalResponse{Approved: true})
				}
				if verdictAlreadyTaken {
					req.writeMu.Lock()
					entered := make(chan struct{})
					go func() {
						close(entered)
						deliver()
					}()
					<-entered
				}

				registry.mu.Lock()
				registry.applySnapshot("work", s, WorkSessionSnapshot{State: workSessionPaused, Revision: 1})
				registry.mu.Unlock()
				if verdictAlreadyTaken {
					req.writeMu.Unlock()
				} else {
					go deliver()
				}

				_, route, managed, _, _ = am.selectSudoRequest(t.Context(), 44, leader, sudoPeerBinding{}, resolve, nil)
				am.mu.Unlock()
				assert.Nil(t, route)
				assert.True(t, managed)
				var response SudoApprovalResponse
				require.NoError(t, json.NewDecoder(local).Decode(&response))
				assert.False(t, response.Approved)
				assert.Equal(t, "Work session fenced", response.Reason)
				require.NoError(t, <-result)
			})
		})
	}
}

func TestPlacedSudoFenceInvalidatedByControlState(t *testing.T) {
	for _, scenario := range []string{"reconnect", "same revision conflict", "expiry"} {
		t.Run(scenario, func(t *testing.T) {
			registry := newWorkSessionRegistry(nil, nil)
			now := time.Now()
			registry.now = func() time.Time { return now }
			s := registry.session("work")
			s.known, s.state, s.revision = true, workSessionActive, 3
			s.expiresAt = now.Add(time.Hour)
			binding := &workSessionBinding{registry: registry, attribution: protocol.WorkSession{ID: "work"}}
			fence := binding.sudoFence()
			require.NotNil(t, fence)

			switch scenario {
			case "reconnect":
				registry.invalidateAll()
			case "same revision conflict":
				registry.mu.Lock()
				result, _, _ := registry.decideTransition(workSessionControl{
					ProtocolVersion: 1, Revision: 3, State: workSessionPaused,
					TransitionID: "conflict",
				}, s, workSessionPaused)
				registry.mu.Unlock()
				require.Equal(t, "conflict", result.Error)
			case "expiry":
				now = s.expiresAt
			}
			assert.Nil(t, binding.sudoFence())
			if scenario != "expiry" {
				assert.ErrorIs(t, fence.Err(), context.Canceled)
			}

			am := newTestAuthManager()
			client, agent := net.Pipe()
			t.Cleanup(func() { _ = client.Close() })
			request := newSudoRequest(agent, SudoApprovalRequest{RequestID: "44"})
			request.workSession, request.fence = binding, fence
			done := make(chan error, 1)
			go func() { done <- am.deliverVerdict(request, SudoApprovalResponse{Approved: true}) }()
			var response SudoApprovalResponse
			require.NoError(t, json.NewDecoder(client).Decode(&response))
			require.NoError(t, <-done)
			assert.False(t, response.Approved)
		})
	}
}

func TestNewActiveRevisionCancelsPendingSudo(t *testing.T) {
	for _, source := range []string{"state read", "Resume"} {
		t.Run(source, func(t *testing.T) {
			server := &fakeControlServer{}
			server.set(workSessionActive, 4)
			registry := newTestRegistry(server)
			s := registry.session(wsID)
			s.known, s.state, s.revision = true, workSessionActive, 3
			s.expiresAt = server.state.ExpiresAt
			binding := &workSessionBinding{registry: registry, attribution: attribution(3)}
			fence := binding.sudoFence()
			require.NotNil(t, fence)
			if source == "state read" {
				require.NoError(t, registry.reconcile(t.Context(), wsID))
			} else {
				msg := workSessionControl{ProtocolVersion: 1, Revision: 4, State: workSessionActive, TransitionID: "resume"}
				if !s.expiresAt.IsZero() {
					msg.ExpiresAt = s.expiresAt.Format(time.RFC3339Nano)
				}
				registry.mu.Lock()
				_, _, _ = registry.decideTransition(msg, s, workSessionActive)
				registry.mu.Unlock()
			}
			require.EqualValues(t, 4, s.revision)
			assert.ErrorIs(t, fence.Err(), context.Canceled)
		})
	}
}

func TestOwnerRemovedDuringDeadlineRefreshGetsNoApproval(t *testing.T) {
	for _, reads := range []int{1, 2} {
		t.Run(fmt.Sprintf("read %d", reads), func(t *testing.T) { testOwnerRemovedDuringRefresh(t, reads) })
	}
}

func testOwnerRemovedDuringRefresh(t *testing.T, lastRead int) {
	logs := captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		server := &fakeControlServer{}
		server.set(workSessionActive, 3)
		server.state.ExpiresAt = time.Now().Add(2 * time.Hour)
		registry := newTestRegistry(server)
		registry.now = time.Now
		read := make(chan struct{})
		s := registry.session(wsID)
		reads := 0
		registry.readState = func(ctx context.Context, id string) (WorkSessionSnapshot, error) {
			reads++
			if reads < lastRead {
				// The session is extended while this read still returns the old deadline.
				registry.mu.Lock()
				defer registry.mu.Unlock()
				s.deadlineHint = server.state.ExpiresAt
				return WorkSessionSnapshot{State: workSessionActive, Revision: 3, ExpiresAt: s.expiresAt}, nil
			}
			<-read
			return server.read(ctx, id)
		}
		s.known, s.hasState, s.state, s.revision = true, true, workSessionActive, 3
		s.expiresAt = time.Now().Add(time.Minute)
		defer registry.registerTerminal(wsID, "other", "command")()
		binding := &workSessionBinding{registry: registry, attribution: attribution(3)}
		fence := binding.sudoFence()
		require.NotNil(t, fence)
		time.Sleep(time.Minute)

		am := newTestAuthManager()
		owner := &SessionInfo{PID: 42, SessionID: "websh"}
		am.pidToSessionMap[owner.PID] = owner
		client, agent := net.Pipe()
		defer func() { _ = client.Close() }()
		request := newSudoRequest(agent, SudoApprovalRequest{RequestID: "44"})
		request.owner, request.workSession, request.fence = owner, binding, fence
		done := make(chan error, 1)
		go func() { done <- am.deliverVerdict(request, SudoApprovalResponse{Approved: true}) }()
		synctest.Wait()
		am.mu.Lock()
		delete(am.pidToSessionMap, owner.PID)
		am.mu.Unlock()
		close(read)

		var response SudoApprovalResponse
		require.NoError(t, json.NewDecoder(client).Decode(&response))
		require.NoError(t, <-done)
		assert.False(t, response.Approved)
		assert.Equal(t, "Session ended", response.Reason)
		assert.Contains(t, logs.String(), `"approved":false`)
	})
}

type sudoDeadlineConn struct {
	net.Conn
	deadline   time.Time
	writes     int
	data       []byte
	closed     bool
	failSet    bool
	stall      bool
	stallUntil time.Time
	partial    bool
}

func (c *sudoDeadlineConn) SetWriteDeadline(deadline time.Time) error {
	if c.failSet {
		c.failSet = false
		return errors.New("deadline unavailable")
	}
	c.deadline = deadline
	return nil
}

func (c *sudoDeadlineConn) Write(data []byte) (int, error) {
	c.writes++
	if c.stall && c.writes == 1 {
		<-time.After(time.Until(c.deadline))
		return 0, os.ErrDeadlineExceeded
	}
	if time.Now().Before(c.stallUntil) {
		wake := c.stallUntil
		if c.deadline.Before(wake) {
			wake = c.deadline
		}
		time.Sleep(time.Until(wake))
		if time.Now().Before(c.stallUntil) {
			return 0, os.ErrDeadlineExceeded
		}
	}
	if c.partial {
		data = data[:len(data)-1]
	}
	c.data = append(c.data, data...)
	return len(data), nil
}

func (c *sudoDeadlineConn) Close() error {
	c.closed = true
	return nil
}

func TestSudoVerdictWriteCannotOutliveExpiry(t *testing.T) {
	for _, mode := range []string{"active", "stalled", "stalled past expiry", "partial", "expired", "deadline failure", "unplaced"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				registry := newWorkSessionRegistry(nil, nil)
				session := registry.session("work")
				session.known, session.state = true, workSessionActive
				session.expiresAt = time.Now().Add(time.Second)
				binding := &workSessionBinding{registry: registry, attribution: protocol.WorkSession{ID: "work"}}
				conn := &sudoDeadlineConn{stall: mode == "stalled" || mode == "stalled past expiry", partial: mode == "partial", failSet: mode == "deadline failure"}
				if mode == "stalled past expiry" {
					conn.stallUntil = session.expiresAt.Add(time.Second)
				}
				req := newSudoRequest(conn, SudoApprovalRequest{RequestID: "44"})
				if mode != "unplaced" {
					req.workSession, req.fence = binding, binding.sudoFence()
				}
				if mode == "expired" {
					time.Sleep(time.Until(session.expiresAt))
				}
				start := time.Now()
				err := newTestAuthManager().deliverVerdict(req, SudoApprovalResponse{Approved: true})
				assert.True(t, conn.closed)
				assert.Len(t, req.done, 1)
				if !conn.stall {
					assert.Equal(t, 1, conn.writes)
				}
				switch mode {
				case "stalled", "stalled past expiry":
					require.NoError(t, err)
					assert.Equal(t, 2, conn.writes)
					var reply SudoApprovalResponse
					require.NoError(t, json.Unmarshal(conn.data, &reply))
					assert.False(t, reply.Approved)
					if mode == "stalled past expiry" {
						assert.True(t, time.Now().After(session.expiresAt))
						assert.Equal(t, start.Add(time.Second-sudoDenyWriteReserve+authSocketWriteTimeout), conn.deadline)
						for _, hold := range []bool{false, true} {
							assert.Equal(t, pamReplayDeny, replayApprovalPlugin(conn.data, hold, true))
						}
					} else {
						assert.False(t, time.Now().After(session.expiresAt))
					}
				case "partial":
					assert.ErrorIs(t, err, io.ErrShortWrite)
					assert.False(t, json.Valid(conn.data))
				default:
					require.NoError(t, err)
					var reply SudoApprovalResponse
					require.NoError(t, json.Unmarshal(conn.data, &reply))
					assert.Equal(t, mode == "active" || mode == "unplaced", reply.Approved)
					if mode == "unplaced" {
						assert.Equal(t, start.Add(authSocketWriteTimeout-sudoDenyWriteReserve), conn.deadline)
					}
				}
			})
		})
	}
}

func TestSudoPositiveCheckFencedAtWrite(t *testing.T) {
	for _, mode := range []string{"active", "paused", "expired", "ended", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			registry := newWorkSessionRegistry(nil, nil)
			session := registry.session("work")
			session.known, session.state = true, workSessionActive
			binding := &workSessionBinding{registry: registry, attribution: protocol.WorkSession{ID: "work"}}
			am := newTestAuthManager()
			owner := &SessionInfo{PID: 70, groupPath: "/placed", workSession: binding}
			am.pidToSessionMap[70] = owner
			fence := binding.sudoFence()
			require.NotNil(t, fence)
			switch mode {
			case "paused":
				session.state = workSessionPaused
			case "ended":
				session.state = workSessionEnded
			case "unknown":
				registry.invalidateAll()
			case "expired":
				session.expiresAt = time.Now()
			}
			resolve := func(int, int, sudoPeerBinding) sudoIdentity { return sudoIdentity{parent: 70} }
			_, selected, managed, _, abandoned := am.selectSudoRequestFor(t.Context(), 71, 70, sudoPeerBinding{}, resolve, nil, true)
			am.mu.Unlock()
			require.False(t, abandoned)
			conn := &sudoDeadlineConn{}
			am.sendSudoCheck(conn, IsAlpconRequest{PID: 71}, selected, selected == nil && managed, sudoIdentity{})
			var reply IsAlpconResponse
			require.NoError(t, json.Unmarshal(conn.data, &reply))
			assert.True(t, reply.IsAlpconUser)
			assert.False(t, reply.UnmatchedSession)
			approval := &sudoDeadlineConn{}
			request := newSudoRequest(approval, SudoApprovalRequest{RequestID: "71"})
			request.workSession, request.fence, request.owner = binding, fence, owner
			require.NoError(t, am.deliverVerdict(request, SudoApprovalResponse{Approved: true}))
			var verdict SudoApprovalResponse
			require.NoError(t, json.Unmarshal(approval.data, &verdict))
			assert.Equal(t, mode == "active", verdict.Approved)
		})
	}
}

func TestSudoPlacedRootUsesReleaseOwnershipAndLifecycleFence(t *testing.T) {
	for _, mode := range []string{"active", "paused", "expired", "conflicting owner"} {
		t.Run(mode, func(t *testing.T) {
			registry := newWorkSessionRegistry(nil, nil)
			session := registry.session("work")
			session.known, session.state = true, workSessionActive
			switch mode {
			case "paused":
				session.state = workSessionPaused
			case "expired":
				session.expiresAt = time.Now()
			}
			binding := &workSessionBinding{registry: registry, attribution: protocol.WorkSession{ID: "work"}}
			am := newTestAuthManager()
			const leader = 70
			owner := &SessionInfo{PID: leader, groupPath: "/placed", workSession: binding}
			am.pidToSessionMap[leader] = owner
			group := owner.groupPath
			if mode == "conflicting owner" {
				group = "/other"
				am.pidToSessionMap[71] = &SessionInfo{PID: 71, groupPath: group}
			}
			resolve := func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
				return sudoIdentity{pid: pid, parent: parent, group: group, processUID: "0"}
			}
			_, route, managed, fence, aborted := am.selectSudoRequest(
				t.Context(), 72, leader, sudoPeerBinding{}, resolve, []func(int) (int, bool){func(int) (int, bool) { return 0, false }},
			)
			am.mu.Unlock()
			require.False(t, aborted)
			assert.True(t, managed)
			if mode == "active" {
				assert.Same(t, owner, route)
				assert.NotNil(t, fence)
			} else {
				assert.Nil(t, route)
			}
		})
	}
}

func TestSudoClassificationDoesNotWaitForAnotherPAMWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registry := newWorkSessionRegistry(nil, nil)
		session := registry.session("work")
		session.known, session.state = true, workSessionActive
		binding := &workSessionBinding{registry: registry, attribution: protocol.WorkSession{ID: "work"}}
		am := newTestAuthManager()
		owner := &SessionInfo{PID: 70, groupPath: "/placed", workSession: binding}
		am.pidToSessionMap[70] = owner
		conn := &sudoDeadlineConn{stall: true}
		req := newSudoRequest(conn, SudoApprovalRequest{RequestID: "71"})
		req.workSession, req.fence = binding, binding.sudoFence()
		done := make(chan error, 1)
		go func() { done <- am.deliverVerdict(req, SudoApprovalResponse{Approved: true}) }()
		synctest.Wait()
		start := time.Now()
		_, route, _, _, _ := am.selectSudoRequest(t.Context(), 72, 70, sudoPeerBinding{},
			func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
				return sudoIdentity{pid: pid, parent: parent, group: "/placed"}
			}, nil)
		am.mu.Unlock()
		assert.Same(t, owner, route)
		assert.Equal(t, start, time.Now())
		require.NoError(t, <-done)
	})
}

func TestSudoTimeoutDeliversDenialOnPlainAndHoldPaths(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "hold"}[held], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				registry := newWorkSessionRegistry(nil, nil)
				session := registry.session("work")
				session.known, session.state = true, workSessionActive
				session.expiresAt = time.Now().Add(time.Second)
				binding := &workSessionBinding{registry: registry, attribution: protocol.WorkSession{ID: "work"}}
				conn := &sudoDeadlineConn{}
				req := newSudoRequest(conn, SudoApprovalRequest{RequestID: "44", HoldCapable: held})
				req.workSession, req.fence = binding, binding.sudoFence()
				if held {
					wrote, err := writeInterimFrame(req, &sudoHold{})
					require.NoError(t, err)
					require.True(t, wrote)
				}
				conn.writes = 0
				conn.stall = true
				require.NoError(t, newTestAuthManager().deliverVerdict(req, SudoApprovalResponse{Approved: true}))
				frame := conn.data
				if held {
					var interim []byte
					var found bool
					interim, frame, found = bytes.Cut(frame, []byte("\n"))
					require.True(t, found)
					require.True(t, json.Valid(interim))
				}
				var verdict SudoApprovalResponse
				require.NoError(t, json.Unmarshal(frame, &verdict))
				assert.False(t, verdict.Approved)
				assert.True(t, conn.closed)
			})
		})
	}
}

func TestControlSudoVerdictsShareOneWriteBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newHoldTestManager(t, &fakeAlpacon{})
		previous := SwapAuthManager(am)
		t.Cleanup(func() { SwapAuthManager(previous) })
		owner := am.pidToSessionMap[holdTestPPID]
		start := time.Now()
		var firstDone <-chan struct{}
		first := &sudoDeadlineConn{stallUntil: start.Add(2 * authSocketWriteTimeout)}
		second := &sudoDeadlineConn{}
		for _, client := range []struct {
			id   string
			conn *sudoDeadlineConn
		}{{"44", first}, {"45", second}} {
			req := holdTestRequest(client.id, false)
			req.SessionID = owner.SessionID
			instance := newSudoRequest(client.conn, req)
			am.startSudoWriter(instance)
			owner.Requests[client.id] = instance
			if client.id == "44" {
				firstDone = instance.writer.finished
			}
		}
		control := &ControlClient{}
		dispatch := func(id string, approved bool) {
			t.Helper()
			response := serverVerdict(holdTestRequest(id, false), approved, "")
			data, err := json.Marshal(response)
			require.NoError(t, err)
			message, err := json.Marshal(ControlMessage{Query: "control", Data: data})
			require.NoError(t, err)
			control.HandleMessage(message)
		}

		dispatch("44", true)
		assert.LessOrEqual(t, time.Since(start), authSocketWriteTimeout)

		clientDeadline := start.Add(authSocketWriteTimeout + 200*time.Millisecond)
		dispatch("45", false)
		synctest.Wait()
		require.True(t, time.Now().Before(clientDeadline), "the queued client must still be reading")
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(second.data, false, true))
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(second.data, true, true))
		<-firstDone
	})
}
