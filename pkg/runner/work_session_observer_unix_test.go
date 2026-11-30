//go:build !windows

package runner

import (
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEndKeepsVerifiedMembersUnderObserverContention(t *testing.T) {
	session := OwnedSession{SID: 900031, StartedAt: 100, CommandID: "command"}
	t.Cleanup(func() { unpinSession(session) })
	view := func(extra int) sessionProcessTable {
		members := []int{session.SID}
		if extra != 0 {
			members = append(members, extra)
		}
		return sessionProcessTable{
			members: func(int) ([]int, error) { return members, nil },
			started: func(pid int) (int64, error) {
				if pid == session.SID {
					return session.StartedAt, nil
				}
				return int64(pid), nil
			},
			pgid: func(pid int) (int, error) { return pid, nil },
		}
	}
	// Each scan End makes races an observer refresh that sees a new member
	// and so changes the pin's generation.
	var mu sync.Mutex
	conflicts := 0
	var observers sync.WaitGroup
	t.Cleanup(observers.Wait)
	table := view(0)
	table.members = func(int) ([]int, error) {
		mu.Lock()
		conflicts++
		extra := session.SID + conflicts
		racing := conflicts <= 3
		mu.Unlock()
		if racing {
			done := make(chan struct{})
			observers.Go(func() {
				_, _ = refreshSessionPinWithTable(session, nil, view(extra))
				close(done)
			})
			select {
			case <-done:
			case <-time.After(50 * time.Millisecond):
			}
		}
		return []int{session.SID}, nil
	}

	control := newProcessControl(nil).(*groupProcessControl)
	control.table = table
	control.readState = func(int) (procState, error) { return procRunning, nil }
	control.signalGroups = func(int, map[int]commandcancel.SessionMember, syscall.Signal) ([]int, error) {
		return []int{session.SID}, nil
	}
	terminated := false
	control.terminate = func(int, time.Duration, func() (map[int]commandcancel.SessionMember, error)) ([]int, bool, error) {
		terminated = true
		return nil, true, nil
	}
	effect, err := control.End(wsID, OwnedWork{Sessions: []OwnedSession{session}})
	require.NoError(t, err)
	assert.True(t, terminated, "End still has verified members to signal")
	assert.Equal(t, uint32(1), effect.AffectedTrees)
}

func TestSessionObserverSlowsDownOnceTheLeaderExits(t *testing.T) {
	for _, leaderRuns := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			session := OwnedSession{SID: 900033, StartedAt: 100}
			child := session.SID + 1
			sessionPins.mu.Lock()
			sessionPins.m[keyOf(session)] = &sessionPin{members: map[int]int64{session.SID: session.StartedAt, child: 101}}
			sessionPins.mu.Unlock()
			var mu sync.Mutex
			scans := 0
			table := sessionProcessTable{
				members: func(int) ([]int, error) {
					mu.Lock()
					defer mu.Unlock()
					scans++
					if leaderRuns {
						return []int{session.SID, child}, nil
					}
					return []int{child}, nil
				},
				started: func(pid int) (int64, error) {
					if pid == child {
						return 101, nil
					}
					if leaderRuns {
						return session.StartedAt, nil
					}
					return 0, syscall.ESRCH
				},
			}
			pinSessionWithTable(session, table, func(int) (procState, error) { return procRunning, nil })
			mu.Lock()
			scans = 0
			mu.Unlock()
			time.Sleep(3 * time.Second)
			synctest.Wait()
			mu.Lock()
			observed := scans
			mu.Unlock()
			unpinSession(session)
			synctest.Wait()
			if leaderRuns {
				assert.GreaterOrEqual(t, observed, 50, "the observer follows a running leader every 50 ms")
			} else {
				assert.LessOrEqual(t, observed, 4, "the observer checks about once a second after the leader exits")
				assert.GreaterOrEqual(t, observed, 2)
			}
		})
	}
}
