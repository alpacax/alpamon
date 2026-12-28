//go:build !windows

package runner

import (
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEndReportsIncompleteCoverageAfterTerminatingVerifiedMembers(t *testing.T) {
	session := OwnedSession{SID: 900011, StartedAt: 100, CommandID: "finished"}
	child := session.SID + 1
	t.Cleanup(func() { unpinSession(session) })
	live := true
	control := newProcessControl(nil).(*groupProcessControl)
	control.table = sessionProcessTable{
		members: func(int) ([]int, error) {
			if live {
				return []int{session.SID}, nil
			}
			return nil, nil
		},
		started: func(pid int) (int64, error) {
			if pid == child {
				return 101, nil
			}
			if live {
				return session.StartedAt, nil
			}
			return 0, os.ErrNotExist
		},
		sid:  func(pid int) (int, error) { return pid, nil },
		pgid: func(pid int) (int, error) { return pid, nil },
		outsideChildren: func(int, map[int]int64) (map[int]int64, error) {
			return map[int]int64{child: 101}, nil
		},
	}
	want := map[int]commandcancel.SessionMember{session.SID: {StartedAt: session.StartedAt, PGID: session.SID}}
	control.readState = func(int) (procState, error) { return procRunning, nil }
	control.signalGroups = func(_ int, members map[int]commandcancel.SessionMember, sig syscall.Signal) ([]int, error) {
		assert.Equal(t, syscall.SIGCONT, sig)
		assert.Equal(t, want, members)
		return []int{session.SID}, nil
	}
	control.terminate = func(_ int, _ time.Duration, verify func() (map[int]commandcancel.SessionMember, error)) ([]int, bool, error) {
		members, err := verify()
		assert.NoError(t, err)
		assert.Equal(t, want, members)
		live = false
		members, err = verify()
		assert.NoError(t, err)
		assert.Empty(t, members)
		return nil, true, nil
	}

	effect, err := control.End(wsID, OwnedWork{Sessions: []OwnedSession{session}})
	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
	assert.Equal(t, controlResultFailed, processResult(err))
	assert.Equal(t, uint32(1), effect.AffectedTrees)
	assert.False(t, live)
}

func TestOutsideChildScanUsesParentage(t *testing.T) {
	const parent, child = 42, 44
	table := outsideChildTable{
		pids: func() ([]int32, error) { return []int32{child}, nil },
		sid: func(pid int) (int, error) {
			if pid == parent {
				return parent, nil
			}
			return child - 1, nil
		},
		ppid:    func(int) (int, error) { return parent, nil },
		started: func(pid int) (int64, error) { return int64(pid), nil },
		state:   func(int) (procState, error) { return procRunning, nil },
	}
	members, err := scanOutsideSessionChildren(parent, map[int]int64{parent: parent}, table)
	require.NoError(t, err)
	assert.Equal(t, map[int]int64{child: child}, members)
}

func TestOutsideChildScanRetainsReadErrors(t *testing.T) {
	const parent, child = 42, 44
	table := outsideChildTable{
		pids:    func() ([]int32, error) { return []int32{child}, nil },
		sid:     func(pid int) (int, error) { return pid, nil },
		ppid:    func(int) (int, error) { return parent, nil },
		started: func(pid int) (int64, error) { return int64(pid), nil },
		state:   func(int) (procState, error) { return procRunning, syscall.EACCES },
	}
	_, err := scanOutsideSessionChildren(parent, map[int]int64{parent: parent}, table)
	assert.ErrorIs(t, err, syscall.EACCES)
}

func TestProcessCoverageExcludesExitedMembers(t *testing.T) {
	const sid, child = 42, 44
	table := sessionProcessTable{
		sid:     func(pid int) (int, error) { return pid, nil },
		started: func(pid int) (int64, error) { return int64(pid), nil },
		state:   func(int) (procState, error) { return procZombie, nil },
	}
	outside, err := departedMembers(OwnedSession{SID: sid, StartedAt: sid}, table, nil, nil, map[int]int64{child: child})
	require.NoError(t, err)
	assert.Empty(t, outside)
}

func TestProcessCoverageKeepsAChildObservedInAPartialScan(t *testing.T) {
	session := OwnedSession{SID: 900013, StartedAt: 100}
	child := session.SID + 1
	t.Cleanup(func() { unpinSession(session) })
	table := sessionProcessTable{
		members: func(int) ([]int, error) { return []int{session.SID}, nil },
		sid:     func(pid int) (int, error) { return pid, nil },
		started: func(pid int) (int64, error) {
			if pid == session.SID {
				return session.StartedAt, nil
			}
			return 101, nil
		},
		outsideChildren: func(int, map[int]int64) (map[int]int64, error) {
			return map[int]int64{child: 101}, syscall.EACCES
		},
	}
	_, err := refreshSessionPinWithTable(session, nil, table)
	require.ErrorIs(t, err, syscall.EACCES)

	table.outsideChildren = nil
	_, err = refreshSessionPinWithTable(session, nil, table)
	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
}

func TestProcessControlReportsIncompleteCoverage(t *testing.T) {
	session := OwnedSession{SID: 900005, StartedAt: 100, CommandID: "command"}
	child := session.SID + 1
	sessionPins.mu.Lock()
	sessionPins.m[keyOf(session)] = &sessionPin{members: map[int]int64{session.SID: 100, child: 101}}
	sessionPins.mu.Unlock()
	t.Cleanup(func() { unpinSession(session) })

	control := newProcessControl(nil).(*groupProcessControl)
	control.heldSignals = true
	control.table = sessionProcessTable{
		members: func(int) ([]int, error) { return nil, nil },
		started: func(int) (int64, error) { return 101, nil },
		sid:     func(int) (int, error) { return child, nil },
	}
	work := OwnedWork{Sessions: []OwnedSession{session}}
	_, err := control.Stop(wsID, work)
	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
	_, err = control.End(wsID, work)
	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
}

func TestStopReportsIncompleteCoverageAfterStoppingVerifiedMembers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		session := OwnedSession{SID: 900009, StartedAt: 100, CommandID: "command"}
		child := session.SID + 1
		sessionPins.mu.Lock()
		sessionPins.m[keyOf(session)] = &sessionPin{members: map[int]int64{session.SID: 100, child: 101}}
		sessionPins.mu.Unlock()
		t.Cleanup(func() { unpinSession(session) })

		control := newProcessControl(nil).(*groupProcessControl)
		control.heldSignals = true
		control.table = sessionProcessTable{
			members: func(int) ([]int, error) { return []int{session.SID}, nil },
			started: func(pid int) (int64, error) {
				if pid == session.SID {
					return session.StartedAt, nil
				}
				return 101, nil
			},
			sid:  func(pid int) (int, error) { return pid, nil },
			pgid: func(pid int) (int, error) { return pid, nil },
		}
		states := map[int]procState{session.SID: procRunning, child: procRunning}
		control.readState = func(pid int) (procState, error) { return states[pid], nil }
		control.signalMembers = func(sid int, members map[int]commandcancel.SessionMember, sig syscall.Signal) ([]int, error) {
			assert.Equal(t, session.SID, sid)
			assert.Equal(t, syscall.SIGSTOP, sig)
			assert.Equal(t, map[int]commandcancel.SessionMember{
				session.SID: {StartedAt: session.StartedAt, PGID: session.SID},
			}, members)
			for pid := range members {
				states[pid] = procStopped
			}
			return []int{session.SID}, nil
		}

		effect, err := control.Stop(wsID, OwnedWork{Sessions: []OwnedSession{session}})
		assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
		assert.Equal(t, controlResultFailed, processResult(err))
		assert.Equal(t, uint32(1), effect.AffectedTrees)
		assert.Equal(t, procStopped, states[session.SID])
		assert.Equal(t, procRunning, states[child])
	})
}

func TestProcessControlTracksChildrenOutsideTheSession(t *testing.T) {
	session := OwnedSession{SID: 900007, StartedAt: 100, CommandID: "command"}
	child := session.SID + 1
	t.Cleanup(func() { unpinSession(session) })
	childAlive := true
	table := sessionProcessTable{
		members: func(int) ([]int, error) { return []int{session.SID}, nil },
		started: func(pid int) (int64, error) {
			if pid == session.SID {
				return session.StartedAt, nil
			}
			if childAlive {
				return 101, nil
			}
			return 0, os.ErrNotExist
		},
		sid:  func(pid int) (int, error) { return pid, nil },
		pgid: func(pid int) (int, error) { return pid, nil },
		outsideChildren: func(sid int, parents map[int]int64) (map[int]int64, error) {
			assert.Equal(t, session.SID, sid)
			assert.Equal(t, map[int]int64{session.SID: session.StartedAt}, parents)
			return map[int]int64{child: 101}, nil
		},
	}
	_, err := observedSessionMembers(session, nil, table)
	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)

	table.outsideChildren = nil
	_, err = ownedSessionStatusWithTable(session, table)
	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)

	childAlive = false
	members, err := observedSessionMembers(session, func(int) (procState, error) { return procRunning, nil }, table)
	require.NoError(t, err)
	require.Contains(t, members, session.SID)
	assert.NotContains(t, members, child)
}

func TestOutsideChildScanRetainsParentLookupErrors(t *testing.T) {
	const parent, child = 42, 44
	for _, gone := range []bool{false, true} {
		table := outsideChildTable{
			pids: func() ([]int32, error) { return []int32{child}, nil },
			sid: func(pid int) (int, error) {
				if gone && pid == child {
					return 0, syscall.ESRCH
				}
				return pid, nil
			},
			// Darwin reports EIO, not ESRCH, for a process that exited.
			ppid:    func(int) (int, error) { return 0, syscall.EIO },
			started: func(pid int) (int64, error) { return int64(pid), nil },
			state:   func(int) (procState, error) { return procRunning, nil },
		}
		_, err := scanOutsideSessionChildren(parent, map[int]int64{parent: parent}, table)
		if gone {
			assert.NoError(t, err, "a child that exited during the scan is not unresolved")
		} else {
			assert.ErrorIs(t, err, syscall.EIO, "a live child whose parent cannot be read is unresolved")
		}
	}
}

// partialScanControl owns one verified leader whose outside-child scan fails
// to read a process.
func partialScanControl(t *testing.T, session OwnedSession) *groupProcessControl {
	t.Helper()
	t.Cleanup(func() { unpinSession(session) })
	control := newProcessControl(nil).(*groupProcessControl)
	control.heldSignals = true
	control.table = sessionProcessTable{
		members: func(int) ([]int, error) { return []int{session.SID}, nil },
		started: func(int) (int64, error) { return session.StartedAt, nil },
		sid:     func(pid int) (int, error) { return pid, nil },
		pgid:    func(pid int) (int, error) { return pid, nil },
		outsideChildren: func(int, map[int]int64) (map[int]int64, error) {
			return map[int]int64{}, syscall.EACCES
		},
	}
	return control
}

func TestEndTerminatesVerifiedMembersOfAPartialScan(t *testing.T) {
	session := OwnedSession{SID: 900021, StartedAt: 100, CommandID: "finished"}
	control := partialScanControl(t, session)
	want := map[int]commandcancel.SessionMember{session.SID: {StartedAt: session.StartedAt, PGID: session.SID}}
	states := map[int]procState{session.SID: procRunning}
	control.readState = func(pid int) (procState, error) { return states[pid], nil }
	control.signalGroups = func(int, map[int]commandcancel.SessionMember, syscall.Signal) ([]int, error) {
		return []int{session.SID}, nil
	}
	terminated := false
	control.terminate = func(_ int, _ time.Duration, verify func() (map[int]commandcancel.SessionMember, error)) ([]int, bool, error) {
		members, err := verify()
		assert.NoError(t, err)
		assert.Equal(t, want, members)
		terminated = true
		return nil, true, nil
	}

	_, err := control.End(wsID, OwnedWork{Sessions: []OwnedSession{session}})
	assert.True(t, terminated, "End terminates the members it can still verify")
	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
	assert.Equal(t, controlResultFailed, processResult(err))
}

func TestEndStaysUnconfirmedWhileARecordedProcessCannotBeRead(t *testing.T) {
	session := OwnedSession{SID: 900037, StartedAt: 100, CommandID: "finished"}
	sessionPins.mu.Lock()
	sessionPins.m[keyOf(session)] = &sessionPin{members: map[int]int64{session.SID: session.StartedAt}}
	sessionPins.mu.Unlock()
	t.Cleanup(func() { unpinSession(session) })
	control := newProcessControl(nil).(*groupProcessControl)
	control.table = sessionProcessTable{
		members: func(int) ([]int, error) { return nil, nil },
		started: func(int) (int64, error) { return 0, syscall.EIO },
		sid:     func(pid int) (int, error) { return pid, nil },
	}

	_, err := control.End(wsID, OwnedWork{Sessions: []OwnedSession{session}})

	assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
	assert.Equal(t, controlResultFailed, processResult(err))
}

func TestStopSuspendsVerifiedMembersOfAPartialScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		session := OwnedSession{SID: 900023, StartedAt: 100, CommandID: "command"}
		control := partialScanControl(t, session)
		states := map[int]procState{session.SID: procRunning}
		control.readState = func(pid int) (procState, error) { return states[pid], nil }
		control.signalMembers = func(_ int, members map[int]commandcancel.SessionMember, _ syscall.Signal) ([]int, error) {
			for pid := range members {
				states[pid] = procStopped
			}
			return []int{session.SID}, nil
		}

		_, err := control.Stop(wsID, OwnedWork{Sessions: []OwnedSession{session}})
		assert.Equal(t, procStopped, states[session.SID], "Stop suspends the members it can still verify")
		assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
		assert.Equal(t, controlResultFailed, processResult(err))
	})
}

func TestEndAndStopReportDepartedChildrenAsSurvivors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		session := OwnedSession{SID: 900025, StartedAt: 100, CommandID: "command"}
		child := session.SID + 1
		control := partialScanControl(t, session)
		control.table.started = func(pid int) (int64, error) {
			if pid == child {
				return 101, nil
			}
			return session.StartedAt, nil
		}
		control.table.outsideChildren = func(int, map[int]int64) (map[int]int64, error) {
			return map[int]int64{child: 101}, nil
		}
		states := map[int]procState{session.SID: procRunning, child: procRunning}
		control.readState = func(pid int) (procState, error) { return states[pid], nil }
		control.signalMembers = func(_ int, members map[int]commandcancel.SessionMember, _ syscall.Signal) ([]int, error) {
			for pid := range members {
				states[pid] = procStopped
			}
			return []int{session.SID}, nil
		}
		control.signalGroups = func(int, map[int]commandcancel.SessionMember, syscall.Signal) ([]int, error) {
			return []int{session.SID}, nil
		}
		control.terminate = func(int, time.Duration, func() (map[int]commandcancel.SessionMember, error)) ([]int, bool, error) {
			return nil, true, nil
		}
		departed := []WorkSessionSurvivor{{CommandID: session.CommandID, PID: child, PGID: child}}
		work := OwnedWork{Sessions: []OwnedSession{session}}

		stopped, err := control.Stop(wsID, work)
		assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
		assert.Equal(t, departed, stopped.Survivors)
		ended, err := control.End(wsID, work)
		assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
		assert.Equal(t, departed, ended.Survivors)
	})
}
