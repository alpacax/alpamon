//go:build !windows

package runner

import (
	"syscall"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChildObservationDistinguishesParentAndChildExit(t *testing.T) {
	const parent, child = 42, 44
	for _, childPresent := range []bool{true, false} {
		childReads := 0
		table := outsideChildTable{
			pids:    func() ([]int32, error) { return []int32{child}, nil },
			ppid:    func(int) (int, error) { return parent, nil },
			started: func(pid int) (int64, error) { return int64(pid), nil },
			sid: func(pid int) (int, error) {
				if pid == parent {
					return 0, syscall.ESRCH
				}
				childReads++
				if !childPresent && childReads > 1 {
					return 0, syscall.ESRCH
				}
				return child, nil
			},
		}
		members, err := scanOutsideSessionChildren(parent, map[int]int64{parent: parent}, table)
		assert.Empty(t, members)
		if childPresent {
			assert.ErrorIs(t, err, syscall.ESRCH, "a live child's coverage remains unconfirmed")
		} else {
			assert.NoError(t, err)
		}
	}
}

func TestPartialObservationRetainsPriorMemberIdentities(t *testing.T) {
	session := OwnedSession{SID: 900027, StartedAt: 100}
	child := session.SID + 1
	sessionPins.mu.Lock()
	sessionPins.m[keyOf(session)] = &sessionPin{members: map[int]int64{session.SID: 100, child: 101}}
	sessionPins.mu.Unlock()
	t.Cleanup(func() { unpinSession(session) })

	stateErr := error(syscall.EACCES)
	table := sessionProcessTable{
		members: func(int) ([]int, error) { return []int{session.SID}, nil },
		sid:     func(pid int) (int, error) { return pid, nil },
		started: func(pid int) (int64, error) {
			if pid == child {
				return 101, nil
			}
			return session.StartedAt, nil
		},
		state: func(int) (procState, error) { return procRunning, stateErr },
	}
	members, err := refreshSessionPinWithTable(session, nil, table)
	require.ErrorIs(t, err, syscall.EACCES)
	assert.Equal(t, map[int]int64{session.SID: 100}, members)

	stateErr = nil
	members, err = refreshSessionPinWithTable(session, nil, table)
	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
	assert.Equal(t, map[int]int64{session.SID: 100}, members)
	assert.Equal(t, []WorkSessionSurvivor{{PID: child}}, departedSurvivors([]OwnedSession{session}, table))
}
