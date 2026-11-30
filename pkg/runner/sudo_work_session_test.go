package runner

import (
	"context"
	"encoding/json"
	"net"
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
				route, managed, fence := am.classifySudoRouteLocked(44, id, owner, true)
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

				route, managed, _ = am.classifySudoRouteLocked(44, id, owner, true)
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
