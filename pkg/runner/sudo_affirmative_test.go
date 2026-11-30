package runner

import (
	"encoding/json"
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
