//go:build !windows

package runner

import (
	"errors"
	"syscall"
	"testing"
	"time"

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

func TestObservationKeepsChildIdentityAfterReparenting(t *testing.T) {
	session := OwnedSession{SID: 900029, StartedAt: 100}
	parent, child := session.SID+1, session.SID+2
	t.Cleanup(func() { unpinSession(session) })
	parentPresent := true
	started := func(pid int) (int64, error) {
		switch pid {
		case session.SID:
			return session.StartedAt, nil
		case parent:
			if !parentPresent {
				return 0, syscall.ESRCH
			}
			return 101, nil
		default:
			return 102, nil
		}
	}
	table := sessionProcessTable{
		members: func(int) ([]int, error) {
			if parentPresent {
				return []int{session.SID, parent}, nil
			}
			return []int{session.SID}, nil
		},
		sid: func(pid int) (int, error) {
			if pid == child {
				return child, nil
			}
			return session.SID, nil
		},
		started: started,
		outsideChildren: func(sid int, parents map[int]int64) (map[int]int64, error) {
			return scanOutsideSessionChildren(sid, parents, outsideChildTable{
				pids: func() ([]int32, error) { return []int32{int32(child)}, nil },
				ppid: func(int) (int, error) {
					if parentPresent {
						return parent, nil
					}
					return 1, nil
				},
				sid: func(pid int) (int, error) {
					if pid == parent {
						parentPresent = false
						return 0, syscall.ESRCH
					}
					return child, nil
				},
				started: started,
				state:   func(int) (procState, error) { return procRunning, nil },
			})
		},
	}
	_, err := refreshSessionPinWithTable(session, nil, table)
	require.ErrorIs(t, err, commandcancel.ErrSessionUnverified)

	_, err = refreshSessionPinWithTable(session, nil, table)
	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
	assert.Equal(t, []WorkSessionSurvivor{{PID: child}}, departedSurvivors([]OwnedSession{session}, table))
}

func TestObservationRetainsChildWhenParentChangesDuringScan(t *testing.T) {
	const parent, child = 42, 44
	table := outsideChildTable{
		pids:    func() ([]int32, error) { return []int32{child}, nil },
		ppid:    func(int) (int, error) { return parent, nil },
		started: func(pid int) (int64, error) { return int64(pid), nil },
		sid:     func(pid int) (int, error) { return pid, nil },
		state:   func(int) (procState, error) { return procRunning, nil },
	}
	members, err := scanOutsideSessionChildren(parent, map[int]int64{parent: parent - 1}, table)
	assert.Empty(t, members)
	require.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
	var partial *outsideChildScanError
	require.ErrorAs(t, err, &partial)
	assert.Equal(t, map[int]int64{child: child}, partial.observed)
}

func TestEndReportsCoverageAfterChildParentChangesBetweenReads(t *testing.T) {
	session := OwnedSession{SID: 900033, StartedAt: 100, CommandID: "finished"}
	child := session.SID + 1
	t.Cleanup(func() { unpinSession(session) })
	parentReads := 0
	control := newProcessControl(nil).(*groupProcessControl)
	control.table = sessionProcessTable{
		members: func(int) ([]int, error) { return []int{session.SID}, nil },
		started: func(pid int) (int64, error) {
			if pid == child {
				return 101, nil
			}
			return session.StartedAt, nil
		},
		sid:  func(pid int) (int, error) { return pid, nil },
		pgid: func(pid int) (int, error) { return pid, nil },
	}
	control.readState = func(int) (procState, error) { return procRunning, nil }
	control.table.outsideChildren = func(sid int, parents map[int]int64) (map[int]int64, error) {
		return scanOutsideSessionChildren(sid, parents, outsideChildTable{
			pids: func() ([]int32, error) { return []int32{int32(child)}, nil },
			ppid: func(int) (int, error) {
				parentReads++
				if parentReads == 1 {
					return session.SID, nil
				}
				return 1, nil
			},
			sid:     control.table.sid,
			started: control.table.started,
			state:   control.readState,
		})
	}
	control.signalGroups = func(_ int, members map[int]commandcancel.SessionMember, _ syscall.Signal) ([]int, error) {
		assert.NotContains(t, members, child)
		return []int{session.SID}, nil
	}
	control.terminate = func(_ int, _ time.Duration, verify func() (map[int]commandcancel.SessionMember, error)) ([]int, bool, error) {
		members, err := verify()
		assert.NoError(t, err)
		assert.Contains(t, members, session.SID)
		assert.NotContains(t, members, child)
		return nil, true, nil
	}

	_, err := refreshSessionPinWithTable(session, nil, control.table)
	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)

	effect, err := control.End(wsID, OwnedWork{Sessions: []OwnedSession{session}})
	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
	assert.Equal(t, controlResultFailed, processResult(err))
	assert.Equal(t, []WorkSessionSurvivor{{CommandID: session.CommandID, PID: child, PGID: child}}, effect.Survivors)
}

func TestChildObservationChecksIdentityAcrossParentReads(t *testing.T) {
	const parent, child = 42, 44
	parentRead := false
	table := outsideChildTable{
		pids: func() ([]int32, error) { return []int32{child}, nil },
		ppid: func(int) (int, error) {
			if !parentRead {
				parentRead = true
				return parent, nil
			}
			return 1, nil
		},
		started: func(pid int) (int64, error) {
			if pid == child && parentRead {
				return child + 1, nil
			}
			return int64(pid), nil
		},
		sid:   func(pid int) (int, error) { return pid, nil },
		state: func(int) (procState, error) { return procRunning, nil },
	}
	members, err := scanOutsideSessionChildren(parent, map[int]int64{parent: parent}, table)
	assert.Empty(t, members)
	var partial *outsideChildScanError
	assert.False(t, errors.As(err, &partial), "a different child identity is never retained")
}
