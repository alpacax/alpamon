//go:build !windows

package runner

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/rs/zerolog/log"
	"github.com/shirou/gopsutil/v4/process"
	"golang.org/x/sys/unix"
)

// stopSettle bounds how long Stop waits to observe every owned process
// stopped.
const stopSettle = time.Second

var errSessionObservationChanged = errors.New("process session observation changed")
var errIncompleteProcessCoverage = fmt.Errorf("process coverage is incomplete: %w", commandcancel.ErrSessionUnverified)

// groupProcessControl stops, continues and ends the process groups inside
// the process sessions a Work Session owns. Commands and terminals lead
// their own session, so a session holds a command's group, the children a
// finished command left in it and every job-control group of a terminal.
// Every signal goes through commandcancel, which reads a member's start
// time, SID and PGID again right before it signals. On Linux it signals each
// member through a pidfd, so a reused PID or PGID never receives it. Where
// that is unavailable Stop and Resume are unsupported, and End signals by
// PGID only a session leader's group while alpamon holds that leader
// unreaped; the members of any other group are reported as survivors.
type groupProcessControl struct {
	mu sync.Mutex
	// stopped holds the groups a Stop suspended, per Work Session, each with
	// the members that pin its identity until Resume.
	stopped map[string]map[groupKey]*stoppedGroup
	// cancel is the existing command cancel, applied by End to every owned
	// command and terminal.
	cancel        func(commandID string)
	grace         time.Duration
	readState     func(int) (procState, error)
	readArgs      func(int) ([]string, error)
	table         sessionProcessTable
	signalMembers func(int, map[int]commandcancel.SessionMember, syscall.Signal) ([]int, error)
	signalGroups  func(int, map[int]commandcancel.SessionMember, syscall.Signal) ([]int, error)
	terminate     func(int, time.Duration, func() (map[int]commandcancel.SessionMember, error)) ([]int, bool, error)
	// heldSignals says whether a signal can be delivered only to the
	// process a check verified. Stop and Resume need it.
	heldSignals bool
}

func newProcessControl(cancel func(commandID string)) WorkSessionProcessController {
	table := systemProcessTable()
	table.outsideChildren = outsideSessionChildren
	return &groupProcessControl{
		stopped:   map[string]map[groupKey]*stoppedGroup{},
		cancel:    cancel,
		grace:     commandcancel.GracePeriod,
		readState: processState,
		readArgs:  processArgs,
		table:     table,

		heldSignals:   commandcancel.PinnedSignalsHeld(),
		signalMembers: commandcancel.SignalPinnedSessionMembers,
		signalGroups:  commandcancel.SignalPinnedSessionGroups,
		terminate:     commandcancel.TerminatePinnedSession,
	}
}

func processArgs(pid int) ([]string, error) {
	p, err := process.NewProcess(int32(pid))
	if err != nil {
		return nil, err
	}
	return p.CmdlineSlice()
}

type sessionProcessTable struct {
	members          func(int) ([]int, error)
	started          func(int) (int64, error)
	sid              func(int) (int, error)
	pgid             func(int) (int, error)
	state            func(int) (procState, error)
	outsideChildren  func(int, map[int]int64) (map[int]int64, error)
	ignoreDepartures bool
}

func systemProcessTable() sessionProcessTable {
	return sessionProcessTable{members: commandcancel.SessionMembers, started: processStartTime, sid: unix.Getsid, pgid: syscall.Getpgid, state: processState}
}

func processGone(err error) bool {
	return errors.Is(err, syscall.ESRCH) || errors.Is(err, os.ErrNotExist) || errors.Is(err, process.ErrorProcessNotRunning)
}

// sessionKey names one owned process session: its SID and its leader's
// start time.
type sessionKey struct {
	sid       int
	startedAt int64
}

func keyOf(session OwnedSession) sessionKey {
	return sessionKey{sid: session.SID, startedAt: session.StartedAt}
}

// groupKey names one process group inside an owned process session.
type groupKey struct {
	session sessionKey
	pgid    int
}

// stoppedGroup is a group a Stop suspended. Resume continues it only while
// one of members, by PID and start time, is still in it: a live member keeps
// the PGID from being handed to another group.
type stoppedGroup struct {
	members map[int]int64
}

// sessionPin is what proves an owned process session is still the one
// recorded once its leader is gone: the members last seen in it, by PID and
// start time. A SID with a live member is never handed to a new session, so
// a pinned member still in the session proves the SID was never reused.
type sessionPin struct {
	members    map[int]int64
	departed   map[int]int64
	generation uint64
	stop       chan struct{}
	done       chan struct{}
}

// sessionPins holds the pin of every tracked process session.
var sessionPins = struct {
	mu sync.Mutex
	m  map[sessionKey]*sessionPin
}{m: map[sessionKey]*sessionPin{}}

// pinSession starts tracking session while its leader runs. A session whose
// leader start time is unknown is never owned.
func pinSession(session OwnedSession) {
	pinSessionWithTable(session, systemProcessTable(), processState)
}

func pinSessionWithTable(session OwnedSession, table sessionProcessTable, readState func(int) (procState, error)) {
	if session.missing || session.SID <= 1 || session.StartedAt == 0 {
		return
	}
	sessionPins.mu.Lock()
	pin := sessionPins.m[keyOf(session)]
	if pin != nil && pin.stop != nil {
		sessionPins.mu.Unlock()
		return
	}
	if pin == nil {
		pin = &sessionPin{members: map[int]int64{session.SID: session.StartedAt}}
		sessionPins.m[keyOf(session)] = pin
	}
	pin.stop, pin.done = make(chan struct{}), make(chan struct{})
	sessionPins.mu.Unlock()
	_, _ = refreshSessionPinWithTable(session, pin, table)
	go observeSessionWithTable(session, pin, table, readState)
}

// The observer follows a running leader closely, and what it left slowly.
const (
	observeRunningLeader = 50 * time.Millisecond
	observeExitedLeader  = time.Second
)

func observeSessionWithTable(session OwnedSession, pin *sessionPin, table sessionProcessTable, readState func(int) (procState, error)) {
	defer close(pin.done)
	table.ignoreDepartures = true
	timer := time.NewTimer(observeRunningLeader)
	defer timer.Stop()
	for {
		select {
		case <-pin.stop:
			return
		case <-timer.C:
			members, err := refreshSessionPinWithTable(session, pin, table)
			// A missed descendant already leaves the lookup unverified, so
			// members left by an exited leader need no fast observation. A
			// failed read is retried soon.
			if err == nil && members[session.SID] != session.StartedAt {
				timer.Reset(observeExitedLeader)
			} else {
				timer.Reset(observeRunningLeader)
			}
			if err != nil {
				if errors.Is(err, commandcancel.ErrSessionUnverified) {
					return
				}
				continue
			}
			if len(members) == 0 {
				return
			}
			if len(members) == 1 {
				for pid := range members {
					if state, err := readState(pid); (err == nil && state == procZombie) || processGone(err) {
						remaining, err := refreshSessionPinWithTable(session, pin, table)
						if err == nil && len(remaining) == 0 {
							return
						}
					}
				}
			}
		}
	}
}

// unpinSession stops tracking session.
func unpinSession(session OwnedSession) {
	sessionPins.mu.Lock()
	defer sessionPins.mu.Unlock()
	removeSessionPin(keyOf(session))
}

// removeSessionPin requires sessionPins.mu.
func removeSessionPin(key sessionKey) {
	if pin := sessionPins.m[key]; pin != nil && pin.stop != nil {
		close(pin.stop)
	}
	delete(sessionPins.m, key)
}

func adoptSession(session OwnedSession) {
	verifiedMembers(session)
}

// ownedMember is one live process of an owned session.
type ownedMember struct {
	session OwnedSession
	pid     int
	pgid    int
	started int64
}

// ownedMembers lists the live processes of the owned sessions whose identity
// is proven, and fails closed for any other: a session is ours while its
// recorded leader runs, or while a member it was last seen with is still in
// it.
func ownedMembers(sessions []OwnedSession) []ownedMember {
	return ownedMembersWithState(sessions, processState)
}

func ownedMembersWithState(sessions []OwnedSession, readState func(int) (procState, error)) []ownedMember {
	members, _ := lookupOwnedMembers(sessions, readState, systemProcessTable())
	return members
}

func lookupOwnedMembers(sessions []OwnedSession, readState func(int) (procState, error), table sessionProcessTable) ([]ownedMember, error) {
	return lookupOwnedMembersWithCoverage(sessions, readState, table, nil)
}

// A caller that accepts verified members despite incomplete coverage provides
// a flag to retain that outcome separately from lookup errors.
func lookupOwnedMembersWithCoverage(sessions []OwnedSession, readState func(int) (procState, error), table sessionProcessTable, incomplete *bool) ([]ownedMember, error) {
	var members []ownedMember
	var errs []error
	for _, session := range sessions {
		observed, err := observedSessionMembersWithCoverage(session, readState, table, incomplete)
		if err != nil {
			errs = append(errs, err)
		}
		for _, pid := range slices.Sorted(maps.Keys(observed)) {
			member := observed[pid]
			members = append(members, ownedMember{session: session, pid: pid, pgid: member.PGID, started: member.StartedAt})
		}
	}
	return members, errors.Join(errs...)
}

func observedSessionMembers(session OwnedSession, readState func(int) (procState, error), table sessionProcessTable) (map[int]commandcancel.SessionMember, error) {
	return observedSessionMembersWithCoverage(session, readState, table, nil)
}

func observedSessionMembersWithCoverage(session OwnedSession, readState func(int) (procState, error), table sessionProcessTable, incomplete *bool) (map[int]commandcancel.SessionMember, error) {
	starts, err := refreshSessionPinWithTable(session, nil, table)
	if incomplete != nil && errors.Is(err, errIncompleteProcessCoverage) {
		if err != errIncompleteProcessCoverage {
			log.Warn().Err(err).Int("sid", session.SID).Msg("Could not verify every process a work session owns.")
		}
		*incomplete = true
		err = nil
	}
	if err != nil || starts == nil {
		return nil, err
	}
	self := syscall.Getpgrp()
	members := map[int]commandcancel.SessionMember{}
	var errs []error
	for _, pid := range slices.Sorted(maps.Keys(starts)) {
		state, err := readState(pid)
		if err != nil {
			if processGone(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("read process %d state: %w", pid, err))
		} else if state == procZombie {
			continue
		}
		pgid, err := table.pgid(pid)
		if err != nil {
			if !processGone(err) {
				errs = append(errs, err)
			}
			continue
		}
		if pgid <= 1 || pgid == self {
			continue
		}
		members[pid] = commandcancel.SessionMember{StartedAt: starts[pid], PGID: pgid}
	}
	if len(members) == 0 && len(starts) > 0 && len(errs) == 0 {
		remaining, err := table.members(session.SID)
		if err != nil {
			return nil, err
		}
		for _, pid := range remaining {
			if _, known := starts[pid]; !known {
				return nil, commandcancel.ErrSessionUnverified
			}
		}
	}
	return members, errors.Join(errs...)
}

// State reads do not establish identity; an unreaped member can still pin it.
func verifiedMembers(session OwnedSession) map[int]int64 {
	return refreshSessionPin(session, nil)
}

// refreshSessionPin lets an observer update only the pin it started with;
// an in-flight observation cannot recreate a pin removed by unpinSession.
func refreshSessionPin(session OwnedSession, expected *sessionPin) map[int]int64 {
	starts, _ := refreshSessionPinWithTable(session, expected, systemProcessTable())
	return starts
}

// pinRefreshes serializes the refreshes of each session's pin, so an
// observer and a process action do not keep invalidating each other's scan.
var pinRefreshes = struct {
	mu sync.Mutex
	m  map[sessionKey]*pinRefresh
}{m: map[sessionKey]*pinRefresh{}}

type pinRefresh struct {
	mu   sync.Mutex
	refs int
}

func lockPinRefresh(key sessionKey) func() {
	pinRefreshes.mu.Lock()
	refresh := pinRefreshes.m[key]
	if refresh == nil {
		refresh = &pinRefresh{}
		pinRefreshes.m[key] = refresh
	}
	refresh.refs++
	pinRefreshes.mu.Unlock()
	refresh.mu.Lock()
	return func() {
		refresh.mu.Unlock()
		pinRefreshes.mu.Lock()
		defer pinRefreshes.mu.Unlock()
		if refresh.refs--; refresh.refs == 0 {
			delete(pinRefreshes.m, key)
		}
	}
}

func refreshSessionPinWithTable(session OwnedSession, expected *sessionPin, table sessionProcessTable) (map[int]int64, error) {
	defer lockPinRefresh(keyOf(session))()
	for range 3 {
		starts, err := refreshSessionPinOnce(session, expected, table)
		if !errors.Is(err, errSessionObservationChanged) {
			return starts, err
		}
	}
	return nil, errSessionObservationChanged
}

func refreshSessionPinOnce(session OwnedSession, expected *sessionPin, table sessionProcessTable) (map[int]int64, error) {
	if session.missing {
		return map[int]int64{}, nil
	}
	if session.SID <= 1 {
		return nil, nil
	}
	if session.StartedAt == 0 {
		for range 2 {
			members, err := table.members(session.SID)
			if err != nil {
				return nil, err
			}
			if len(members) > 0 {
				return nil, fmt.Errorf("session %d start time unavailable: %w", session.SID, commandcancel.ErrSessionUnverified)
			}
		}
		return map[int]int64{}, nil
	}
	key := keyOf(session)
	sessionPins.mu.Lock()
	before := sessionPins.m[key]
	var generation uint64
	var known, departed map[int]int64
	if before != nil {
		generation = before.generation
		known, departed = before.members, before.departed
	}
	sessionPins.mu.Unlock()

	pids, err := table.members(session.SID)
	if err != nil {
		return nil, err
	}
	starts := map[int]int64{}
	for _, pid := range pids {
		started, err := table.started(pid)
		if err != nil {
			if processGone(err) {
				continue
			}
			return nil, err
		}
		if started == 0 {
			return nil, fmt.Errorf("process %d start time unavailable", pid)
		}
		if table.sid != nil {
			sid, err := table.sid(pid)
			if processGone(err) || err == nil && sid != session.SID {
				continue
			}
			if err != nil {
				return nil, err
			}
		}
		starts[pid] = started
	}
	outside, retired, outsideErr := scanDepartedMembers(session, table, starts, known, departed)
	var remaining []int
	var remainingErr error
	if len(starts) == 0 {
		remaining, remainingErr = table.members(session.SID)
	}

	sessionPins.mu.Lock()
	defer sessionPins.mu.Unlock()
	pin, ok := sessionPins.m[key]
	if expected != nil && pin != expected {
		return nil, nil
	}
	if pin != before || pin != nil && pin.generation != generation {
		return nil, errSessionObservationChanged
	}
	if pin == nil && len(outside) > 0 {
		pin = &sessionPin{members: map[int]int64{session.SID: session.StartedAt}}
		sessionPins.m[key] = pin
		ok = true
	}
	if pin != nil && !maps.Equal(pin.departed, outside) {
		pin.departed = outside
		pin.generation++
	}
	if pin != nil && len(retired) > 0 {
		members := maps.Clone(pin.members)
		for identity := range retired {
			if members[identity.pid] == identity.started {
				delete(members, identity.pid)
			}
		}
		if !maps.Equal(pin.members, members) {
			pin.members = members
			pin.generation++
		}
	}
	if remainingErr != nil {
		return nil, remainingErr
	}
	var coverageErr error
	switch {
	case outsideErr != nil && table.ignoreDepartures:
		return nil, outsideErr
	case outsideErr != nil:
		// The verified members stay controllable; the scan's failure leaves
		// coverage incomplete.
		coverageErr = errors.Join(errIncompleteProcessCoverage, outsideErr)
	case len(outside) > 0 && !table.ignoreDepartures:
		coverageErr = errIncompleteProcessCoverage
	}
	if len(remaining) > 0 {
		return nil, commandcancel.ErrSessionUnverified
	}
	if len(starts) == 0 {
		if len(outside) == 0 && outsideErr == nil {
			removeSessionPin(key)
		}
		return starts, coverageErr
	}
	leaderStart := starts[session.SID]
	if leaderStart != 0 && leaderStart != session.StartedAt {
		if len(outside) == 0 && outsideErr == nil {
			removeSessionPin(key)
		}
		return nil, coverageErr
	}
	verified := false
	for pid, started := range starts {
		if (pid != session.SID || started != session.StartedAt) && (pin == nil || pin.members[pid] != started) {
			continue
		}
		if table.sid != nil {
			sid, err := table.sid(pid)
			if processGone(err) || err == nil && sid != session.SID {
				return nil, errSessionObservationChanged
			}
			if err != nil {
				return nil, err
			}
			current, err := table.started(pid)
			if processGone(err) || err == nil && current != started {
				return nil, errSessionObservationChanged
			}
			if err != nil {
				return nil, err
			}
		}
		verified = true
		break
	}
	if !verified {
		return nil, commandcancel.ErrSessionUnverified
	}
	if !ok {
		pin = &sessionPin{}
		sessionPins.m[key] = pin
	}
	pinMembers := starts
	if outsideErr != nil && len(pin.members) > 0 {
		pinMembers = maps.Clone(pin.members)
		maps.Copy(pinMembers, starts)
	}
	if !maps.Equal(pin.members, pinMembers) {
		pin.members = pinMembers
		pin.generation++
	}
	return starts, coverageErr
}

func departedMembers(session OwnedSession, table sessionProcessTable, starts, known, departed map[int]int64) (map[int]int64, error) {
	outside, _, err := scanDepartedMembers(session, table, starts, known, departed)
	return outside, err
}

type observedIdentity struct {
	pid     int
	started int64
}

func scanDepartedMembers(session OwnedSession, table sessionProcessTable, starts, known, departed map[int]int64) (map[int]int64, map[observedIdentity]struct{}, error) {
	outside := make(map[int]int64)
	if table.sid == nil {
		return outside, nil, nil
	}
	maps.Copy(outside, departed)
	retired := make(map[observedIdentity]struct{})
	var errs []error
	for index, members := range []map[int]int64{known, departed} {
		for pid, started := range members {
			if index == 1 && known[pid] == started {
				continue
			}
			if starts[pid] == started {
				if outside[pid] == started {
					delete(outside, pid)
				}
				continue
			}
			left, gone, err := checkRecordedDeparture(session.SID, pid, started, table)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if gone {
				retired[observedIdentity{pid: pid, started: started}] = struct{}{}
			}
			if left {
				outside[pid] = started
			} else if outside[pid] == started {
				delete(outside, pid)
			}
		}
	}
	if table.outsideChildren != nil {
		for pid, started := range starts {
			if known[pid] == started || pid == session.SID && started == session.StartedAt {
				children, err := table.outsideChildren(session.SID, starts)
				mergeObservedChildren(outside, children, retired)
				var partial *outsideChildScanError
				if errors.As(err, &partial) {
					mergeObservedChildren(outside, partial.observed, retired)
				}
				errs = append(errs, err)
				break
			}
		}
	}
	return outside, retired, errors.Join(errs...)
}

func mergeObservedChildren(outside, children map[int]int64, retired map[observedIdentity]struct{}) {
	for pid, started := range children {
		if _, gone := retired[observedIdentity{pid: pid, started: started}]; !gone {
			outside[pid] = started
		}
	}
}

func checkRecordedDeparture(sid, pid int, started int64, table sessionProcessTable) (left, gone bool, err error) {
	current, err := table.started(pid)
	if processGone(err) || err == nil && current != started {
		return false, true, nil
	}
	if err != nil {
		return false, false, err
	}
	currentSID, err := table.sid(pid)
	if processGone(err) {
		return false, true, nil
	}
	if err != nil || currentSID == sid {
		return false, false, err
	}
	if table.state != nil {
		state, err := table.state(pid)
		if processGone(err) || err == nil && state == procZombie {
			return false, true, nil
		}
		if err != nil {
			return false, false, err
		}
	}
	current, err = table.started(pid)
	if processGone(err) || err == nil && current != started {
		return false, true, nil
	}
	return err == nil, false, err
}

type outsideChildTable struct {
	pids    func() ([]int32, error)
	sid     func(int) (int, error)
	ppid    func(int) (int, error)
	started func(int) (int64, error)
	state   func(int) (procState, error)
}

func outsideSessionChildren(sid int, parents map[int]int64) (map[int]int64, error) {
	return scanOutsideSessionChildren(sid, parents, outsideChildTable{
		pids: process.Pids, sid: unix.Getsid, started: processStartTime, state: processState,
		ppid: func(pid int) (int, error) {
			child := &process.Process{Pid: int32(pid)}
			ppid, err := child.Ppid()
			return int(ppid), err
		},
	})
}

type outsideChildScanError struct {
	cause    error
	observed map[int]int64
}

func (e *outsideChildScanError) Error() string { return e.cause.Error() }
func (e *outsideChildScanError) Unwrap() error { return e.cause }

// scanOutsideSessionChildren observes children that still have a verifiable parent.
func scanOutsideSessionChildren(sid int, parents map[int]int64, table outsideChildTable) (map[int]int64, error) {
	pids, err := table.pids()
	if err != nil {
		return nil, err
	}
	outside := make(map[int]int64)
	var observed map[int]int64
	var errs []error
	for _, rawPID := range pids {
		pid := int(rawPID)
		childSID, err := table.sid(pid)
		if processGone(err) || err == nil && childSID == sid {
			continue
		}
		childStart, startErr := table.started(pid)
		if processGone(startErr) {
			continue
		}
		ppid, err := table.ppid(pid)
		if err != nil {
			// The parent is unknown, so the child may be ours.
			if !outsideChildGone(pid, table) {
				errs = append(errs, fmt.Errorf("read process %d parent: %w", pid, err))
			}
			continue
		}
		if parents[ppid] == 0 {
			continue
		}
		if startErr != nil {
			if !outsideChildGone(pid, table) {
				errs = append(errs, fmt.Errorf("read child process %d start: %w", pid, startErr))
			}
			continue
		}
		started, err := outsideChildStart(pid, sid, ppid, childStart, parents[ppid], table)
		if err != nil {
			if !outsideChildGone(pid, table) {
				errs = append(errs, fmt.Errorf("read child process %d: %w", pid, err))
				if started != 0 {
					if observed == nil {
						observed = make(map[int]int64)
					}
					observed[pid] = started
				}
			}
			continue
		}
		if started != 0 {
			outside[pid] = started
		}
	}
	err = errors.Join(errs...)
	if len(observed) > 0 {
		err = &outsideChildScanError{cause: err, observed: observed}
	}
	return outside, err
}

// outsideChildGone confirms the child's own disappearance after a failed read.
func outsideChildGone(pid int, table outsideChildTable) bool {
	_, err := table.sid(pid)
	return processGone(err)
}

func outsideChildStart(pid, sid, parent int, started, expectedParentStart int64, table outsideChildTable) (int64, error) {
	if started == 0 {
		return 0, commandcancel.ErrSessionUnverified
	}
	observationErr, retain := outsideChildCoverage(pid, sid, parent, expectedParentStart, table)
	if !retain {
		return 0, observationErr
	}
	current, err := table.started(pid)
	if err != nil {
		return started, errors.Join(observationErr, err)
	}
	if current != started {
		return 0, observationErr
	}
	return started, observationErr
}

func outsideChildCoverage(pid, sid, parent int, expectedParentStart int64, table outsideChildTable) (error, bool) {
	currentParent, parentErr := table.ppid(pid)
	childSID, sidErr := table.sid(pid)
	if sidErr == nil && childSID == sid {
		return nil, false
	}
	if parentErr == nil {
		if currentParent != parent {
			parentErr = commandcancel.ErrSessionUnverified
		} else {
			parentErr = verifyOutsideChildParent(parent, sid, expectedParentStart, table)
		}
	}
	if err := errors.Join(parentErr, sidErr); err != nil {
		return err, true
	}
	state, err := table.state(pid)
	return err, err != nil || state != procZombie
}

func verifyOutsideChildParent(parent, sid int, expectedStart int64, table outsideChildTable) error {
	started, err := table.started(parent)
	if err != nil {
		return err
	}
	if started != expectedStart {
		return commandcancel.ErrSessionUnverified
	}
	currentSID, err := table.sid(parent)
	if err != nil {
		return err
	}
	if currentSID != sid {
		return commandcancel.ErrSessionUnverified
	}
	return nil
}

func ownedSessionAlive(session OwnedSession) bool {
	alive, err := ownedSessionStatus(session)
	return alive || err != nil
}

func ownedSessionStatus(session OwnedSession) (bool, error) {
	return ownedSessionStatusWithTable(session, systemProcessTable())
}

func ownedSessionStatusWithTable(session OwnedSession, table sessionProcessTable) (bool, error) {
	members, err := lookupOwnedMembers([]OwnedSession{session}, processState, table)
	return len(members) > 0, err
}

// processStartedAt returns the start time of pid in Unix milliseconds, or 0.
func processStartedAt(pid int) int64 {
	started, _ := processStartTime(pid)
	return started
}

func processStartTime(pid int) (int64, error) {
	return commandcancel.ProcessStartTime(pid)
}

func treesOf(members []ownedMember) uint32 {
	var sids []int
	for _, member := range members {
		sids = append(sids, member.session.SID)
	}
	slices.Sort(sids)
	return uint32(len(slices.Compact(sids)))
}

// sessionsOf lists the sessions that have a member, once each.
func sessionsOf(members []ownedMember) []OwnedSession {
	var sessions []OwnedSession
	for _, member := range members {
		if !slices.Contains(sessions, member.session) {
			sessions = append(sessions, member.session)
		}
	}
	return sessions
}

// departedSurvivors lists the live processes each session's pin last saw
// outside its session: owned, but out of reach of Stop and End.
func departedSurvivors(sessions []OwnedSession, table sessionProcessTable) []WorkSessionSurvivor {
	var survivors []WorkSessionSurvivor
	for _, session := range sessions {
		var departed map[int]int64
		sessionPins.mu.Lock()
		if pin := sessionPins.m[keyOf(session)]; pin != nil {
			departed = maps.Clone(pin.departed)
		}
		sessionPins.mu.Unlock()
		for _, pid := range slices.Sorted(maps.Keys(departed)) {
			if started, err := table.started(pid); err != nil || started != departed[pid] {
				continue
			}
			if table.state != nil {
				if state, err := table.state(pid); err == nil && state == procZombie || processGone(err) {
					continue
				}
			}
			survivor := WorkSessionSurvivor{CommandID: session.CommandID, PID: pid}
			if table.pgid != nil {
				survivor.PGID, _ = table.pgid(pid)
			}
			survivors = append(survivors, survivor)
		}
	}
	return survivors
}

func survivorOf(member ownedMember) WorkSessionSurvivor {
	return WorkSessionSurvivor{CommandID: member.session.CommandID, PID: member.pid, PGID: member.pgid}
}

// Stop sends SIGSTOP to every owned process, again to any that appears
// meanwhile, until every owned process is observed stopped. It is
// unsupported where a signal cannot be held to the process it was checked
// against.
func (c *groupProcessControl) Stop(id string, owned OwnedWork) (ProcessEffect, error) {
	if !c.heldSignals {
		return ProcessEffect{}, errProcessControlUnsupported
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	stopped := c.stopped[id]
	if stopped == nil {
		stopped = map[groupKey]*stoppedGroup{}
		c.stopped[id] = stopped
	}

	var effect ProcessEffect
	var errs []error
	incomplete := false
	var deadline time.Time
	for {
		alreadyIncomplete := incomplete
		members, lookupErr := lookupOwnedMembersWithCoverage(owned.Sessions, c.readState, c.table, &incomplete)
		if incomplete && !alreadyIncomplete {
			errs = append(errs, errIncompleteProcessCoverage, errProcessSurvivors)
		}
		if effect.AffectedTrees == 0 {
			effect.AffectedTrees = treesOf(members)
		}
		if lookupErr != nil {
			for _, member := range members {
				effect.Survivors = append(effect.Survivors, survivorOf(member))
			}
			return effect, errors.Join(errors.Join(errs...), lookupErr, errProcessSurvivors)
		}
		var running []ownedMember
		var unreadable []ownedMember
		var stateErrs []error
		for _, member := range members {
			state, err := c.readState(member.pid)
			if err != nil {
				unreadable = append(unreadable, member)
				stateErrs = append(stateErrs, fmt.Errorf("read process %d state: %w", member.pid, err))
			} else if state != procStopped && state != procZombie {
				running = append(running, member)
			}
		}
		if len(unreadable) > 0 {
			for _, member := range slices.Concat(running, unreadable) {
				effect.Survivors = append(effect.Survivors, survivorOf(member))
			}
			return effect, errors.Join(append(slices.Concat(errs, stateErrs), errProcessSurvivors)...)
		}
		if len(running) == 0 {
			if incomplete {
				effect.Survivors = append(effect.Survivors, departedSurvivors(owned.Sessions, c.table)...)
			}
			return effect, errors.Join(errs...)
		}
		if deadline.IsZero() {
			deadline = time.Now().Add(stopSettle)
		} else if !time.Now().Before(deadline) {
			effect.Survivors = []WorkSessionSurvivor{}
			for _, member := range running {
				effect.Survivors = append(effect.Survivors, survivorOf(member))
			}
			if incomplete {
				effect.Survivors = append(effect.Survivors, departedSurvivors(owned.Sessions, c.table)...)
			}
			return effect, errors.Join(append(errs, errProcessSurvivors)...)
		}
		for _, session := range sessionsOf(running) {
			pending := map[int]bool{}
			for _, member := range running {
				if member.session == session {
					pending[member.pgid] = true
				}
			}
			pins := memberPins(members, session, func(member ownedMember) bool { return pending[member.pgid] })
			signalled, err := c.signalMembers(session.SID, pins, syscall.SIGSTOP)
			if err != nil {
				errs = append(errs, err)
			}
			for _, pgid := range signalled {
				key := groupKey{session: keyOf(session), pgid: pgid}
				group := stopped[key]
				if group == nil {
					group = &stoppedGroup{members: map[int]int64{}}
					stopped[key] = group
				}
				for _, member := range members {
					if member.session == session && member.pgid == pgid {
						group.members[member.pid] = member.started
					}
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Continue sends SIGCONT to the members a Stop suspended of the groups that
// are still owned and still the groups it suspended, and to no other
// process. It is unsupported where Stop is.
func (c *groupProcessControl) Continue(id string, owned OwnedWork) (ProcessEffect, error) {
	if !c.heldSignals {
		return ProcessEffect{}, errProcessControlUnsupported
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	stopped := c.stopped[id]
	if len(stopped) == 0 {
		return ProcessEffect{}, nil
	}

	var continued []ownedMember
	var errs []error
	table := c.table
	table.outsideChildren = nil
	table.ignoreDepartures = true
	members, lookupErr := lookupOwnedMembers(owned.Sessions, c.readState, table)
	if lookupErr != nil {
		return ProcessEffect{}, lookupErr
	}
	for key, group := range stopped {
		var current []ownedMember
		pinned := false
		for _, member := range members {
			if keyOf(member.session) == key.session && member.pgid == key.pgid {
				current = append(current, member)
				pinned = pinned || group.members[member.pid] == member.started
			}
		}
		if !pinned {
			if len(current) > 0 {
				log.Warn().Str("work_session_id", id).Int("pgid", key.pgid).Msg("Left a stopped process group stopped: it is no longer the group a Stop suspended.")
			}
			continue
		}
		pins := map[int]commandcancel.SessionMember{}
		for _, member := range current {
			if group.members[member.pid] == member.started {
				pins[member.pid] = commandcancel.SessionMember{StartedAt: member.started, PGID: member.pgid}
			}
		}
		signalled, err := c.signalMembers(key.session.sid, pins, syscall.SIGCONT)
		if err != nil {
			errs = append(errs, err)
		}
		if len(signalled) > 0 {
			continued = append(continued, current...)
		}
	}
	if len(errs) == 0 {
		delete(c.stopped, id)
	}
	return ProcessEffect{AffectedTrees: treesOf(continued)}, errors.Join(errs...)
}

func memberPins(members []ownedMember, session OwnedSession, include func(ownedMember) bool) map[int]commandcancel.SessionMember {
	pins := map[int]commandcancel.SessionMember{}
	for _, member := range members {
		if member.session == session && (include == nil || include(member)) {
			pins[member.pid] = commandcancel.SessionMember{StartedAt: member.started, PGID: member.pgid}
		}
	}
	return pins
}

// End cancels every owned command and terminal, then continues every owned
// group so a stopped process can act on TERM, and terminates each owned
// session with TERM and, after the grace period, KILL. Each signal is sent
// only while a pinned member still proves the session: TERM can end the
// member that pinned it, and what is left is reported, not killed. A
// session with a survivor keeps its pin for later control; the others are
// not tracked afterwards.
func (c *groupProcessControl) End(id string, owned OwnedWork) (ProcessEffect, error) {
	c.mu.Lock()
	delete(c.stopped, id)
	c.mu.Unlock()
	survived := map[sessionKey]bool{}
	defer func() {
		for _, session := range owned.Sessions {
			if !survived[keyOf(session)] {
				unpinSession(session)
			}
		}
	}()

	incomplete := false
	members, lookupErr := lookupOwnedMembersWithCoverage(owned.Sessions, c.readState, c.table, &incomplete)
	sessions := sessionsOf(members)
	var errs []error
	if lookupErr != nil {
		errs = append(errs, lookupErr)
	}
	if lookupErr != nil || incomplete {
		for _, session := range owned.Sessions {
			survived[keyOf(session)] = true
		}
	}
	for _, session := range sessions {
		if _, err := c.signalGroups(session.SID, memberPins(members, session, nil), syscall.SIGCONT); err != nil {
			errs = append(errs, err)
			survived[keyOf(session)] = true
		}
	}
	if c.cancel != nil {
		for _, commandID := range slices.Concat(owned.Commands, owned.Terminals) {
			c.cancel(commandID)
		}
	}

	effect := ProcessEffect{AffectedTrees: treesOf(members), Survivors: []WorkSessionSurvivor{}}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, session := range sessions {
		baseline := memberPins(members, session, nil)
		wg.Go(func() {
			partial := false
			survivors, _, err := c.terminate(session.SID, c.grace, func() (map[int]commandcancel.SessionMember, error) {
				return terminationSessionMembersWithCoverage(session, baseline, c.readState, c.table, &partial)
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
			}
			incomplete = incomplete || partial
			survived[keyOf(session)] = survived[keyOf(session)] || len(survivors) > 0 || err != nil || partial
			for _, pid := range survivors {
				pgid, _ := syscall.Getpgid(pid)
				effect.Survivors = append(effect.Survivors, WorkSessionSurvivor{CommandID: session.CommandID, PID: pid, PGID: pgid})
			}
		})
	}
	wg.Wait()
	if incomplete {
		errs = append(errs, errIncompleteProcessCoverage)
		effect.Survivors = append(effect.Survivors, departedSurvivors(owned.Sessions, c.table)...)
	}
	if len(effect.Survivors) > 0 {
		errs = append(errs, errProcessSurvivors)
	}
	return effect, errors.Join(errs...)
}

func terminationSessionMembers(session OwnedSession, baseline map[int]commandcancel.SessionMember, readState func(int) (procState, error), table sessionProcessTable) (map[int]commandcancel.SessionMember, error) {
	return terminationSessionMembersWithCoverage(session, baseline, readState, table, nil)
}

func terminationSessionMembersWithCoverage(session OwnedSession, baseline map[int]commandcancel.SessionMember, readState func(int) (procState, error), table sessionProcessTable, incomplete *bool) (map[int]commandcancel.SessionMember, error) {
	members, err := observedSessionMembersWithCoverage(session, readState, table, incomplete)
	if err != nil || len(members) == 0 {
		return members, err
	}
	for pid, initial := range baseline {
		if current, ok := members[pid]; ok && current.StartedAt == initial.StartedAt {
			return members, nil
		}
	}
	return nil, nil
}

// Inventory includes metadata for at most workSessionInventoryLimit entries,
// followed by one basic entry when the caller must mark the report truncated.
func (c *groupProcessControl) Inventory(owned OwnedWork) ([]WorkSessionProcess, error) {
	entries := []WorkSessionProcess{}
	table := c.table
	table.outsideChildren = nil
	table.ignoreDepartures = true
	members, lookupErr := lookupOwnedMembers(owned.Sessions, c.readState, table)
	for _, member := range members {
		if len(entries) == workSessionInventoryLimit {
			entries = append(entries, WorkSessionProcess{Kind: member.session.Kind, CommandID: member.session.CommandID, PID: member.pid})
			break
		}
		state, err := c.readState(member.pid)
		if err != nil {
			if !processGone(err) {
				lookupErr = errors.Join(lookupErr, err)
			}
			continue
		}
		if state == procZombie {
			continue
		}
		entry := WorkSessionProcess{
			Kind:      member.session.Kind,
			CommandID: member.session.CommandID,
			PID:       member.pid,
			PGID:      member.pgid,
			State:     processRunning,
			Args:      []string{},
		}
		if state == procStopped {
			entry.State = processStopped
		}
		if member.started != 0 {
			entry.StartedAt = time.UnixMilli(member.started).UTC().Format(time.RFC3339Nano)
		}
		if args, err := c.readArgs(member.pid); err == nil {
			entry.Args = cutArgs(args, workSessionArgsLimit)
		}
		entries = append(entries, entry)
	}
	return entries, lookupErr
}

// procState is what processState observed of one process.
type procState int

const (
	procRunning procState = iota
	procStopped
	procZombie
)
