package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSudoAffirmativeInterruptSettlesBeforeDenial(t *testing.T) {
	for _, accepted := range []int{0, 4, len(`{"approved":true}`)} {
		t.Run(map[int]string{0: "zero", 4: "partial", len(`{"approved":true}`): "complete"}[accepted], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				peer, writer := net.Pipe()
				defer func() { _ = peer.Close() }()
				defer func() { _ = writer.Close() }()
				attempt := newSudoAffirmativeAttempt(writer)
				type outcome struct {
					n   int
					err error
				}
				result := make(chan outcome, 1)
				go func() {
					n, err := attempt.write([]byte(`{"approved":true}`), time.Now().Add(authSocketWriteTimeout))
					result <- outcome{n, err}
				}()
				if accepted != 0 {
					prefix := make([]byte, accepted)
					_, err := io.ReadFull(peer, prefix)
					require.NoError(t, err)
				}
				synctest.Wait()
				require.NoError(t, attempt.interrupt())
				got := <-result
				assert.Equal(t, accepted, got.n)
				select {
				case <-attempt.settled:
				default:
					t.Fatal("affirmative was not settled")
				}
				if accepted != 0 {
					return
				}
				require.Error(t, got.err)

				deny := make(chan error, 1)
				go func() {
					_, err := writeSudoDenial(writer, SudoApprovalResponse{Approved: false}, func() { _ = writer.Close() })
					deny <- err
				}()
				synctest.Wait()
				require.NoError(t, attempt.interrupt(), "late interruption must leave the denial deadline alone")
				var response SudoApprovalResponse
				require.NoError(t, json.NewDecoder(peer).Decode(&response))
				assert.False(t, response.Approved)
				require.NoError(t, <-deny)
			})
		})
	}
}

func TestSudoAffirmativeInterruptedBeforeWrite(t *testing.T) {
	peer, writer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	t.Cleanup(func() { _ = writer.Close() })
	attempt := newSudoAffirmativeAttempt(writer)
	require.NoError(t, attempt.interrupt())
	n, err := attempt.write([]byte(`{"approved":true}`), time.Now().Add(authSocketWriteTimeout))
	assert.Zero(t, n)
	assert.ErrorIs(t, err, errSudoAffirmativeInterrupted)
}

type progressingSudoConn struct {
	sudoDeadlineConn
	chunk int
}

func (c *progressingSudoConn) Write(data []byte) (int, error) {
	return c.sudoDeadlineConn.Write(data[:min(len(data), c.chunk)])
}

func TestSudoDenialCompletesProgressingShortWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &progressingSudoConn{chunk: 3}
		start := time.Now()
		n, err := writeSudoDenial(conn, SudoApprovalResponse{Approved: false}, func() { _ = conn.Close() })
		require.NoError(t, err)
		assert.Equal(t, n, len(conn.data))
		assert.Greater(t, conn.writes, 1)
		assert.Equal(t, start.Add(authSocketWriteTimeout), conn.deadline)
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(conn.data, false, true))
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(conn.data, true, true))
	})
}

func TestSudoInterimLeavesDenialItsOwnWriteWindow(t *testing.T) {
	for _, approved := range []bool{false, true} {
		name := "original denial"
		if approved {
			name = "approval past its cutoff"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				am := newHoldTestManager(t, &fakeAlpacon{})
				peer, conn := net.Pipe()
				defer func() { _ = peer.Close() }()
				req := newSudoRequest(conn, holdTestRequest("44", true))
				am.startSudoWriter(req)
				hold := &sudoHold{ref: "pending", waitSeconds: 300}
				interimDone := make(chan error, 1)
				go func() {
					_, err := writeInterimFrame(req, hold)
					interimDone <- err
				}()
				synctest.Wait()
				req.selectFinalWrite()
				req.queueFinalWrite(sudoFinalWrite{response: SudoApprovalResponse{Approved: approved}})
				time.Sleep(authSocketWriteTimeout - sudoDenyWriteReserve/2)
				pending := make([]byte, len(interimFrame(hold)))
				_, err := io.ReadFull(peer, pending)
				require.NoError(t, err)
				assert.Equal(t, interimFrame(hold), pending)
				require.NoError(t, <-interimDone)

				time.Sleep(time.Second)
				data, err := io.ReadAll(peer)
				require.NoError(t, err)
				assert.Equal(t, pamReplayDeny, replayApprovalPlugin(data, false, true))
				assert.Equal(t, pamReplayDeny, replayApprovalPlugin(data, true, true))
				if approved {
					var final SudoApprovalResponse
					require.NoError(t, json.Unmarshal(data, &final))
					assert.Equal(t, context.DeadlineExceeded.Error(), final.Reason)
				}
				<-req.writer.finished
				require.NoError(t, req.writer.err)
			})
		})
	}
}

func TestSudoPartialInterimDoesNotAppendFinal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newHoldTestManager(t, &fakeAlpacon{})
		peer, conn := net.Pipe()
		defer func() { _ = peer.Close() }()
		req := newSudoRequest(conn, holdTestRequest("44", true))
		am.startSudoWriter(req)
		hold := &sudoHold{ref: "pending", waitSeconds: 300}
		interimDone := make(chan struct{})
		go func() {
			defer close(interimDone)
			_, _ = writeInterimFrame(req, hold)
		}()
		prefix := make([]byte, 4)
		_, err := io.ReadFull(peer, prefix)
		require.NoError(t, err)
		assert.Equal(t, interimFrame(hold)[:len(prefix)], prefix)

		req.selectFinalWrite()
		req.queueFinalWrite(sudoFinalWrite{response: SudoApprovalResponse{Approved: false}})
		<-interimDone
		data, err := io.ReadAll(peer)
		require.NoError(t, err)
		assert.Empty(t, data)
		<-req.writer.finished
		require.Error(t, req.writer.err)
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(prefix, false, true))
	})
}

func TestStalledEarlyApprovalCannotDelayAnotherDenial(t *testing.T) {
	for _, same := range []bool{false, true} {
		t.Run(map[bool]string{false: "separate sessions", true: "same session"}[same], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				am := newHoldTestManager(t, &fakeAlpacon{})
				previous := SwapAuthManager(am)
				t.Cleanup(func() { SwapAuthManager(previous) })
				owner := am.pidToSessionMap[holdTestPPID]
				registry := newWorkSessionRegistry(nil, nil)
				for _, id := range []string{"a", "b"} {
					session := registry.session(id)
					session.known, session.state = true, workSessionActive
				}
				binding := func(id string) *workSessionBinding {
					return &workSessionBinding{registry: registry, attribution: protocol.WorkSession{ID: id}}
				}
				aPeer, aConn := net.Pipe()
				defer func() { _ = aPeer.Close() }()
				cPeer, cConn := net.Pipe()
				defer func() { _ = cPeer.Close() }()
				register := func(id string, conn net.Conn, work *workSessionBinding) *SudoRequest {
					req := holdTestRequest(id, false)
					req.SessionID = owner.SessionID
					result := newSudoRequest(conn, req)
					if work != nil {
						result.workSession, result.fence = work, work.sudoFence()
					}
					am.startSudoWriter(result)
					am.mu.Lock()
					owner.Requests[id] = result
					am.mu.Unlock()
					return result
				}
				a := register("44", aConn, binding("a"))
				bindingB := binding("b")
				if same {
					bindingB = a.workSession
				}
				b := register("45", &sudoDeadlineConn{}, bindingB)
				c := register("46", cConn, nil)
				control := &ControlClient{}
				dispatch := func(id string, approved bool) {
					response := serverVerdict(holdTestRequest(id, false), approved, "")
					payload, err := json.Marshal(response)
					require.NoError(t, err)
					frame, err := json.Marshal(ControlMessage{Query: "control", Data: payload})
					require.NoError(t, err)
					control.handleMessage(frame, false)
				}

				a.posting = true
				dispatch("44", true) // Park the verdict while the POST is outstanding.
				early, ok := am.settlePost(a, nil, nil)
				require.True(t, ok)
				require.True(t, a.queueFinalWrite(sudoFinalWrite{response: early}))
				synctest.Wait() // A has entered its affirmative write.
				dispatch("45", true)
				var stalled []*SudoRequest
				var stalledPeers []net.Conn
				for _, id := range []string{"47", "48", "49", "50", "51", "52", "53", "54"} {
					peer, conn := net.Pipe()
					t.Cleanup(func() { _ = peer.Close() })
					stalled = append(stalled, register(id, conn, bindingB))
					stalledPeers = append(stalledPeers, peer)
					dispatch(id, true)
					dispatch(id, false) // A duplicate cannot take a second final slot.
				}
				dispatch("46", false)

				type capture struct {
					data []byte
					err  error
				}
				captured := make(chan capture, 1)
				go func() {
					data, err := io.ReadAll(cPeer)
					captured <- capture{data, err}
				}()
				synctest.Wait()
				require.Len(t, captured, 1, "the healthy client must have captured a complete frame")
				peer := <-captured
				require.NoError(t, peer.err)
				assert.Equal(t, pamReplayDeny, replayApprovalPlugin(peer.data, false, true))
				assert.Equal(t, pamReplayDeny, replayApprovalPlugin(peer.data, true, true))
				select {
				case <-a.writer.finished:
					t.Fatal("the first affirmative was no longer blocked")
				default:
				}
				<-c.writer.finished
				for i, req := range stalled {
					assert.False(t, isClosed(req.writer.finished))
					require.NoError(t, stalledPeers[i].Close())
					<-req.writer.finished
				}
				require.NoError(t, aPeer.Close())
				<-a.writer.finished
				<-b.writer.finished
			})
		})
	}
}

func TestControlDenialDoesNotWaitForWorkSessionEffects(t *testing.T) {
	for _, kind := range []string{"end", "pause"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				registry, effect, server := newBlockingEndRegistry(t)
				am := newHoldTestManager(t, &fakeAlpacon{})
				previous := SwapAuthManager(am)
				t.Cleanup(func() { SwapAuthManager(previous) })
				owner := am.pidToSessionMap[holdTestPPID]
				peer, conn := net.Pipe()
				defer func() { _ = peer.Close() }()
				req := holdTestRequest("44", false)
				req.SessionID = owner.SessionID
				request := newSudoRequest(conn, req)
				am.startSudoWriter(request)
				owner.Requests["44"] = request

				cc := &ControlClient{workSessions: registry}
				registry.mu.Lock()
				session := registry.session(attribution(0).ID)
				oldVersion := session.controlVersion
				registry.mu.Unlock()
				if kind == "end" {
					frame := controlFrame(t, "work_session_end", 1, workSessionEnded, "human_end")
					cc.handleMessage(frame, false)
					<-effect.started
					cc.handleMessage(frame, false)
				} else {
					session.input.RLock()
					cc.handleMessage(pauseFrame(t, 1), false)
				}

				payload, err := json.Marshal(serverVerdict(req, false, ""))
				require.NoError(t, err)
				frame, err := json.Marshal(ControlMessage{Query: "control", Data: payload})
				require.NoError(t, err)
				cc.handleMessage(frame, false)
				peerBytes, err := io.ReadAll(peer)
				require.NoError(t, err)
				assert.Equal(t, pamReplayDeny, replayApprovalPlugin(peerBytes, false, true))

				registry.mu.Lock()
				version := session.controlVersion
				done := session.controlEffect
				registry.mu.Unlock()
				assert.Greater(t, version, oldVersion)
				assert.Zero(t, server.resultCount())
				if kind == "end" {
					close(effect.release)
				} else {
					session.input.RUnlock()
				}
				<-done
				registry.mu.Lock()
				if session.stopInventory != nil {
					close(session.stopInventory)
					session.stopInventory = nil
				}
				registry.mu.Unlock()
				if kind == "end" {
					assert.Equal(t, 1, effect.endCount())
					require.Equal(t, 2, server.resultCount())
					server.mu.Lock()
					assert.Equal(t, server.results[0], server.results[1])
					server.mu.Unlock()
				}
			})
		})
	}
}

func TestSudoExpiryOnlyUpdateSettlesAffirmativeBeforeReceipt(t *testing.T) {
	for _, source := range []string{"snapshot", "control"} {
		t.Run(source, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				receipt := make(chan WorkSessionControlResult, 1)
				r := newWorkSessionRegistry(nil, func(result WorkSessionControlResult) { receipt <- result })
				const id = "22222222-2222-4222-8222-222222222222"
				s := r.session(id)
				s.known, s.state = true, workSessionActive
				s.expiresAt = time.Now().Add(time.Hour)
				binding := &workSessionBinding{registry: r, attribution: protocol.WorkSession{ID: id}}
				peer, conn := net.Pipe()
				defer func() { _ = peer.Close() }()
				req := newSudoRequest(conn, SudoApprovalRequest{RequestID: "44"})
				req.workSession, req.fence = binding, binding.sudoFence()
				done := make(chan error, 1)
				am := newTestAuthManager()
				go func() { done <- am.deliverVerdict(req, SudoApprovalResponse{Approved: true}) }()
				synctest.Wait()

				expires := time.Now().Add(time.Second)
				if source == "snapshot" {
					r.mu.Lock()
					r.applySnapshot(id, s, WorkSessionSnapshot{State: workSessionActive, Revision: 1, ExpiresAt: expires})
					r.mu.Unlock()
				} else {
					raw, err := json.Marshal(workSessionControl{
						ProtocolVersion: 1, Type: "work_session_resume", WorkSessionID: id,
						Revision: 1, State: workSessionActive, TransitionID: "shorten",
						ExpiresAt: expires.Format(time.RFC3339Nano),
					})
					require.NoError(t, err)
					r.dispatchControl(raw)
					assert.Equal(t, controlResultConfirmed, (<-receipt).Result)
				}
				require.ErrorIs(t, req.fence.Err(), context.Canceled)
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("the denial should still be waiting for the client to read")
				default:
				}
				data, err := io.ReadAll(peer)
				require.NoError(t, err)
				assert.Equal(t, pamReplayDeny, replayApprovalPlugin(data, false, true))
				require.NoError(t, <-done)
			})
		})
	}
}

func TestSudoSessionRemovalDeniesWhilePostIsBlocked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		posting, release := make(chan struct{}), make(chan struct{})
		server := &fakeAlpacon{approvalBody: "{}", onApproval: func() {
			close(posting)
			<-release
		}}
		am := newHoldTestManager(t, server)
		client, agent := net.Pipe()
		defer func() { _ = client.Close() }()
		done := make(chan struct{})
		go func() {
			defer close(done)
			am.handleSudoRequest(agent)
		}()
		require.NoError(t, json.NewEncoder(client).Encode(holdTestRequest("44", false)))
		<-posting

		am.RemovePIDSessionMapping(holdTestPPID)
		data, err := io.ReadAll(client)
		require.NoError(t, err)
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(data, false, true))
		select {
		case <-done:
			t.Fatal("the POST must still be outstanding")
		default:
		}
		close(release)
		<-done
		assert.Len(t, server.recorded(), 1)
	})
}

type pausedAuthRead struct {
	net.Conn
	ready, release chan struct{}
}

func (c *pausedAuthRead) Read(buf []byte) (int, error) {
	n, err := c.Conn.Read(buf)
	close(c.ready)
	<-c.release
	return n, err
}

func TestSudoShutdownReplaysPolicyDenial(t *testing.T) {
	for _, state := range []string{"mid-read", "partial request after six seconds", "read before publication", "awaiting verdict"} {
		t.Run(state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				am := newHoldTestManager(t, &fakeAlpacon{approvalBody: "{}"})
				client, agent := net.Pipe()
				defer func() { _ = client.Close() }()
				conn := agent
				var paused *pausedAuthRead
				if state == "read before publication" {
					paused = &pausedAuthRead{Conn: agent, ready: make(chan struct{}), release: make(chan struct{})}
					conn = paused
				}
				am.trackAuthSocket(conn)
				done := make(chan struct{})
				go func() {
					defer close(done)
					defer am.untrackAuthSocket(conn)
					am.handleSudoRequest(conn)
				}()
				request, err := json.Marshal(holdTestRequest("44", false))
				require.NoError(t, err)
				switch state {
				case "partial request after six seconds":
					_, err = client.Write(request[:4])
					require.NoError(t, err)
				case "mid-read":
				default:
					_, err = client.Write(request)
					require.NoError(t, err)
				}
				if paused != nil {
					<-paused.ready
				}
				synctest.Wait()
				stopped := make(chan struct{})
				go func() {
					defer close(stopped)
					am.Stop()
				}()
				synctest.Wait()
				if state == "mid-read" || state == "partial request after six seconds" {
					time.Sleep(6 * time.Second)
					assert.False(t, isClosed(stopped))
					if state == "partial request after six seconds" {
						request = request[4:]
					}
					_, err = client.Write(request)
					require.NoError(t, err)
				}
				if paused != nil {
					close(paused.release)
				}
				received, err := io.ReadAll(client)
				require.NoError(t, err)
				<-done
				<-stopped
				assert.Equal(t, pamReplayDeny, replayApprovalPlugin(received, false, true))
				assert.Empty(t, am.sockets)
			})
		})
	}
}

func TestSudoShutdownRepliesAfterRequest(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		check, tracked, blockLocal bool
		want                       pamReplayResult
	}{
		{name: "tracked check", check: true, tracked: true, want: pamReplayDeny},
		{name: "untracked check", check: true, want: pamReplayContinue},
		{name: "blocked local command", blockLocal: true, want: pamReplayDeny},
		{name: "allowed local command", want: pamReplayAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				am := newHoldTestManager(t, &fakeAlpacon{})
				am.blockLocalSudo = tc.blockLocal
				if !tc.tracked {
					delete(am.pidToSessionMap, holdTestPPID)
				}
				peer, agent := net.Pipe()
				defer func() { _ = peer.Close() }()
				am.trackAuthSocket(agent)
				go am.handleSudoRequest(agent)
				stopped := make(chan struct{})
				go func() { am.Stop(); close(stopped) }()
				synctest.Wait()
				req := holdTestRequest("44", false)
				if tc.check {
					require.NoError(t, json.NewEncoder(peer).Encode(IsAlpconRequest{Type: "check_user", PID: req.PID, PPID: req.PPID}))
				} else {
					require.NoError(t, json.NewEncoder(peer).Encode(req))
				}
				data, err := io.ReadAll(peer)
				require.NoError(t, err)
				frame, valid := pamReplayObject(data)
				require.True(t, valid)
				if tc.check {
					assert.Equal(t, tc.tracked, frame["is_alpacon_user"])
					assert.Equal(t, tc.want, replayPAMCheck(data, false, pamReplayTagged, []byte(`{"approved":false}`)))
				} else {
					assert.Equal(t, tc.want, replayApprovalPlugin(data, false, true))
				}
				<-stopped
			})
		})
	}
}

func TestSudoShutdownCapsWaitForSilentPeers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newHoldTestManager(t, &fakeAlpacon{})
		var peers []net.Conn
		for range 2 {
			peer, agent := net.Pipe()
			peers = append(peers, peer)
			defer func() { _ = peer.Close() }()
			am.trackAuthSocket(agent)
			go am.handleSudoRequest(agent)
		}
		stopped := make(chan struct{})
		go func() { am.Stop(); close(stopped) }()
		synctest.Wait()
		time.Sleep(9 * time.Second)
		synctest.Wait()
		assert.False(t, isClosed(stopped))
		time.Sleep(time.Second)
		synctest.Wait()
		assert.True(t, isClosed(stopped), "two silent clients share one 10-second cap")

		for _, peer := range peers {
			require.NoError(t, json.NewEncoder(peer).Encode(holdTestRequest("44", false)),
				"the drain must leave accepted sockets open")
			data, err := io.ReadAll(peer)
			require.NoError(t, err)
			frame, valid := pamReplayObject(data)
			require.True(t, valid)
			assert.Equal(t, false, frame["approved"])
		}
	})
}

func TestSudoShutdownWaitsForReplyAfterReadGrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newHoldTestManager(t, &fakeAlpacon{})
		peer, agent := net.Pipe()
		defer func() { _ = peer.Close() }()
		am.trackAuthSocket(agent)
		go am.handleSudoRequest(agent)
		stopped := make(chan struct{})
		go func() { am.Stop(); close(stopped) }()
		synctest.Wait()
		time.Sleep(9 * time.Second)
		require.NoError(t, json.NewEncoder(peer).Encode(holdTestRequest("44", false)))
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		assert.False(t, isClosed(stopped), "a completed request keeps its write budget")
		data, err := io.ReadAll(peer)
		require.NoError(t, err)
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(data, false, true))
		<-stopped
	})
}

func TestSudoShutdownSettlesPendingFrameBeforeDenial(t *testing.T) {
	for _, partial := range []bool{false, true} {
		name := "complete"
		if partial {
			name = "partial timeout"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &fakeAlpacon{approvalBody: pendingBody(300)}
				am := newHoldTestManager(t, server)
				peer, socket := net.Pipe()
				defer func() { _ = peer.Close() }()
				am.trackAuthSocket(socket)
				go am.handleSudoRequest(socket)
				req := holdTestRequest("44", true)
				require.NoError(t, json.NewEncoder(peer).Encode(req))
				synctest.Wait()
				stopped := make(chan struct{})
				go func() { am.Stop(); close(stopped) }()
				synctest.Wait()
				assert.False(t, isClosed(stopped))
				if partial {
					prefix := make([]byte, 4)
					_, err := io.ReadFull(peer, prefix)
					require.NoError(t, err)
					<-stopped
					rest, err := io.ReadAll(peer)
					require.NoError(t, err)
					assert.Empty(t, rest)
					assert.Equal(t, pamReplayDeny, replayApprovalPlugin(prefix, true, true))
					return
				}
				time.Sleep(authSocketWriteTimeout - time.Second)
				reader := bufio.NewReader(peer)
				pending, err := reader.ReadBytes('\n')
				require.NoError(t, err)
				assert.Contains(t, string(pending), "sudo_approval_pending")
				time.Sleep(2 * time.Second)
				data, err := io.ReadAll(reader)
				require.NoError(t, err)
				frame, valid := pamReplayObject(data)
				require.True(t, valid)
				assert.Equal(t, false, frame["approved"])
				assert.Equal(t, pamReplayDeny, replayApprovalPlugin(append(pending, data...), true, true))
				<-stopped
			})
		})
	}
}

func TestSudoShutdownAfterDeliveredFinalAppendsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newHoldTestManager(t, &fakeAlpacon{approvalBody: "{}"})
		peer, socket := net.Pipe()
		defer func() { _ = peer.Close() }()
		am.trackAuthSocket(socket)
		go am.handleSudoRequest(socket)
		req := holdTestRequest("44", false)
		require.NoError(t, json.NewEncoder(peer).Encode(req))
		synctest.Wait()
		delivered := make(chan error, 1)
		go func() { delivered <- am.HandleSudoApprovalResponse(serverVerdict(req, true, "")) }()
		data, err := io.ReadAll(peer)
		require.NoError(t, err)
		require.NoError(t, <-delivered)
		am.Stop()
		assert.Equal(t, pamReplayAllow, replayApprovalPlugin(data, false, true))
		assert.JSONEq(t, string(marshalResponse(t, serverVerdict(req, true, ""))), string(data))
	})
}

func TestSudoSessionRemovalDeniesDuringRetryBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeAlpacon{approvalBody: "{}", approvalStatuses: []int{503, 200}}
		am := newHoldTestManager(t, server)
		peer, socket := net.Pipe()
		defer func() { _ = peer.Close() }()
		done := make(chan struct{})
		go func() { defer close(done); am.handleSudoRequest(socket) }()
		require.NoError(t, json.NewEncoder(peer).Encode(holdTestRequest("44", false)))
		synctest.Wait()
		require.Len(t, server.recorded(), 1)
		am.RemovePIDSessionMapping(holdTestPPID)
		data, err := io.ReadAll(peer)
		require.NoError(t, err)
		assert.Len(t, server.recorded(), 1, "denial arrives before the retry")
		frame, valid := pamReplayObject(data)
		require.True(t, valid)
		assert.Equal(t, false, frame["approved"])
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(data, false, true))
		<-done
	})
}

func TestSudoPartialDenialDoesNotDelayAnotherDenial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newHoldTestManager(t, &fakeAlpacon{})
		owner := am.pidToSessionMap[holdTestPPID]
		var peers []net.Conn
		var requests []*SudoRequest
		for _, id := range []string{"44", "45"} {
			peer, socket := net.Pipe()
			defer func() { _ = peer.Close() }()
			request := holdTestRequest(id, false)
			req := newSudoRequest(socket, request)
			req.Request.SessionID = owner.SessionID
			am.startSudoWriter(req)
			owner.Requests[id] = req
			peers = append(peers, peer)
			requests = append(requests, req)
		}
		previous := SwapAuthManager(am)
		t.Cleanup(func() { SwapAuthManager(previous) })
		cc := &ControlClient{}
		dispatch := func(req *SudoRequest) {
			raw, err := json.Marshal(serverVerdict(req.Request, false, ""))
			require.NoError(t, err)
			frame, err := json.Marshal(ControlMessage{Query: "control", Data: raw})
			require.NoError(t, err)
			cc.handleMessage(frame, false)
		}
		dispatch(requests[0])
		prefix := make([]byte, 4)
		_, err := io.ReadFull(peers[0], prefix)
		require.NoError(t, err)
		dispatch(requests[1])
		data, err := io.ReadAll(peers[1])
		require.NoError(t, err)
		assert.False(t, isClosed(requests[0].writer.finished))
		frame, valid := pamReplayObject(data)
		require.True(t, valid)
		assert.Equal(t, false, frame["approved"])
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(data, false, true))
		require.NoError(t, peers[0].Close())
		<-requests[0].writer.finished
		assert.Error(t, requests[0].writer.err)
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(prefix, false, true))
	})
}

type delayedSudoDeadlineConn struct {
	net.Conn
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *delayedSudoDeadlineConn) SetWriteDeadline(deadline time.Time) error {
	c.once.Do(func() {
		close(c.started)
		<-c.release
	})
	return c.Conn.SetWriteDeadline(deadline)
}

func TestSudoAffirmativeInterruptionDuringDeadlineSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peer, raw := net.Pipe()
		defer func() { _ = peer.Close() }()
		defer func() { _ = raw.Close() }()
		conn := &delayedSudoDeadlineConn{Conn: raw, started: make(chan struct{}), release: make(chan struct{})}
		attempt := newSudoAffirmativeAttempt(conn)
		result := make(chan int, 1)
		go func() {
			n, _ := attempt.write([]byte(`{"approved":true}`), time.Now().Add(authSocketWriteTimeout))
			result <- n
		}()
		<-conn.started
		interrupted := make(chan error, 1)
		go func() { interrupted <- attempt.interrupt() }()
		close(conn.release)
		require.NoError(t, <-interrupted)
		assert.Zero(t, <-result)
	})
}

func TestSudoStaleControlCloseLeavesReplacementInstalled(t *testing.T) {
	registry := newWorkSessionRegistry(nil, nil)
	id := attribution(0).ID
	s := registry.session(id)
	s.known, s.state = true, workSessionActive
	binding := &workSessionBinding{registry: registry, attribution: protocol.WorkSession{ID: id}}
	fence := binding.sudoFence()
	require.NotNil(t, fence)

	old, replacement := &websocket.Conn{}, &websocket.Conn{}
	cc := &ControlClient{Conn: replacement, connected: true, workSessions: registry}
	assert.False(t, cc.closeControlConnection(old, true))
	require.NoError(t, cc.reconnectAfterDrop(t.Context(), old))
	require.NoError(t, cc.reconnectAfterSilence(t.Context(), old, nil))
	cc.dispatchConnectionMessage(old, pauseFrame(t, 1))
	assert.Equal(t, workSessionActive, s.state)
	current, _ := cc.connState()
	assert.Same(t, replacement, current)
	assert.NoError(t, fence.Err())
}

func TestControlDenialDoesNotWaitForGuardedStart(t *testing.T) {
	for _, mode := range []string{"pause", "end", "aborted end"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, effect, server := newBlockingEndRegistry(t)
				r.sessionAlive = func(OwnedSession) bool { return true }
				am := newHoldTestManager(t, &fakeAlpacon{})
				previous := SwapAuthManager(am)
				t.Cleanup(func() { SwapAuthManager(previous) })
				binding := &workSessionBinding{registry: r, attribution: attribution(0)}
				started, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
				go func() {
					defer close(completed)
					finish, err := binding.beginProcessStart()
					if err != nil {
						return
					}
					defer finish()
					close(started)
					<-release // Hold the admitted starter before it publishes its process.
					if mode != "aborted end" {
						r.mu.Lock()
						r.session(binding.attribution.ID).processes[84] = OwnedSession{SID: 84}
						r.mu.Unlock()
					}
				}()
				<-started
				// The starter must hold only a reservation, not the reader's action lock.
				if !r.actions.TryLock() {
					close(release)
					<-completed
					t.Fatal("guarded startup holds the registry action lock")
				}
				r.actions.Unlock()

				owner := am.pidToSessionMap[holdTestPPID]
				peer, conn := net.Pipe()
				defer func() { _ = peer.Close() }()
				req := holdTestRequest("44", false)
				req.SessionID = owner.SessionID
				instance := newSudoRequest(conn, req)
				am.startSudoWriter(instance)
				owner.Requests["44"] = instance
				cc := &ControlClient{workSessions: r}
				if mode == "pause" {
					cc.handleMessage(pauseFrame(t, 1), false)
				} else {
					cc.handleMessage(controlFrame(t, "work_session_end", 1, workSessionEnded, "human_end"), false)
				}
				finish, err := binding.beginProcessStart()
				if finish != nil {
					finish()
				}
				assert.Error(t, err, "the published fence must refuse a new start")
				payload, err := json.Marshal(serverVerdict(req, false, ""))
				require.NoError(t, err)
				frame, err := json.Marshal(ControlMessage{Query: "control", Data: payload})
				require.NoError(t, err)
				cc.handleMessage(frame, false)
				data, err := io.ReadAll(peer)
				require.NoError(t, err)
				assert.Equal(t, pamReplayDeny, replayApprovalPlugin(data, false, true))
				assert.Zero(t, server.resultCount(), "the effect must wait for the admitted starter")

				r.mu.Lock()
				session := r.session(binding.attribution.ID)
				done := session.controlEffect
				r.mu.Unlock()
				close(release)
				<-completed
				if mode != "pause" {
					<-effect.started
					close(effect.release)
				}
				<-done
				assert.Equal(t, 1, server.resultCount())
				if mode == "end" {
					require.Len(t, effect.ends, 1)
					require.Len(t, effect.ends[0].Sessions, 1)
					assert.Equal(t, 84, effect.ends[0].Sessions[0].SID)
				}
				if mode == "aborted end" {
					require.Len(t, effect.ends, 1)
					assert.Empty(t, effect.ends[0].Sessions)
				}
				r.mu.Lock()
				if session.stopInventory != nil {
					close(session.stopInventory)
					session.stopInventory = nil
				}
				r.mu.Unlock()
			})
		})
	}
}
