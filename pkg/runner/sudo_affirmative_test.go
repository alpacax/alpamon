package runner

import (
	"encoding/json"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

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
					_, err := writeSudoDenial(writer, SudoApprovalResponse{Approved: false})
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
		n, err := writeSudoDenial(conn, SudoApprovalResponse{Approved: false})
		require.NoError(t, err)
		assert.Equal(t, n, len(conn.data))
		assert.Greater(t, conn.writes, 1)
		assert.Equal(t, start.Add(authSocketWriteTimeout), conn.deadline)
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(conn.data, false, true))
		assert.Equal(t, pamReplayDeny, replayApprovalPlugin(conn.data, true, true))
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
					owner.Requests[id] = result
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
					control.HandleMessage(frame)
				}

				a.posting = true
				dispatch("44", true) // Park the verdict while the POST is outstanding.
				early, ok := am.settlePost(a, nil, nil)
				require.True(t, ok)
				require.True(t, a.queueFinalWrite(sudoFinalWrite{response: early}))
				synctest.Wait() // A has entered its affirmative write.
				dispatch("45", true)
				dispatch("46", false)

				peerBytes, err := io.ReadAll(cPeer)
				require.NoError(t, err)
				assert.Equal(t, pamReplayDeny, replayApprovalPlugin(peerBytes, false, true))
				assert.Equal(t, pamReplayDeny, replayApprovalPlugin(peerBytes, true, true))
				select {
				case <-a.writer.finished:
					t.Fatal("the first affirmative was no longer blocked")
				default:
				}
				<-c.writer.finished
				require.NoError(t, aPeer.Close())
				<-a.writer.finished
				<-b.writer.finished
			})
		})
	}
}
