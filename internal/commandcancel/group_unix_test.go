//go:build !windows

package commandcancel

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTerminationReportsSurvivorsAfterEscalation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var signals []syscall.Signal
		start := time.Now()
		survivors, err := terminate(func(signal syscall.Signal) error { signals = append(signals, signal); return nil }, func() ([]int, error) { return []int{42, 43}, nil }, GracePeriod)
		require.NoError(t, err)
		assert.Equal(t, []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL}, signals)
		assert.Equal(t, []int{42, 43}, survivors)
		assert.Equal(t, GracePeriod+100*time.Millisecond, time.Since(start))
	})
}

func TestTerminationDetectsRealSurvivor(t *testing.T) {
	cmd := exec.Command("sleep", "10")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	// A failed signal leaves a real member for the OS-backed scan to find.
	survivors, err := terminate(func(syscall.Signal) error { return syscall.EPERM }, func() ([]int, error) { return GroupMembers(cmd.Process.Pid) }, time.Millisecond)
	assert.ErrorIs(t, err, syscall.EPERM)
	assert.Contains(t, survivors, cmd.Process.Pid)
}

func TestTerminationRejectsReservedIDs(t *testing.T) {
	// Check the guards before calling them: a regression must never signal PID 1.
	source, err := os.ReadFile("group_unix.go")
	require.NoError(t, err)
	require.True(t, strings.Contains(string(source), "if pgid <= 1 {"))
	require.True(t, strings.Contains(string(source), "if sid <= 1 {"))
	for _, id := range []int{-1, 0, 1} {
		_, sent, err := TerminateGroup(id, 0)
		assert.Error(t, err)
		assert.False(t, sent)
		_, sent, err = TerminateSession(id, 0)
		assert.Error(t, err)
		assert.False(t, sent)
		assert.Error(t, HangupSession(id))
	}
}

func TestTerminationPollsEvery50Milliseconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var scans []time.Time
		_, err := terminate(func(syscall.Signal) error { return nil }, func() ([]int, error) {
			scans = append(scans, time.Now())
			return []int{42}, nil
		}, 100*time.Millisecond)
		require.NoError(t, err)
		require.Len(t, scans, 6) // three grace scans and three post-KILL scans
		assert.Equal(t, 50*time.Millisecond, scans[1].Sub(scans[0]))
	})
}

func TestTerminationListsAgainAfterAFailedList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		killed := false
		var afterKill int
		survivors, err := terminate(func(sig syscall.Signal) error { killed = sig == syscall.SIGKILL; return nil }, func() ([]int, error) {
			if !killed {
				return []int{42}, nil
			}
			afterKill++
			if afterKill == 1 {
				return nil, syscall.EMFILE
			}
			return nil, nil
		}, time.Second)
		require.NoError(t, err)
		assert.Empty(t, survivors)
		assert.Equal(t, 2, afterKill)
	})
}

func TestSignalSessionGroupsSignalsOnlyHeldIdentities(t *testing.T) {
	for _, id := range []int{-1, 0, 1} {
		groups, err := SignalSessionGroups(id, syscall.SIGCONT)
		assert.Error(t, err)
		assert.Empty(t, groups)
	}

	// A session leader with a child in a group of its own.
	cmd := exec.Command("perl", "-e", `if (fork() == 0) { setpgrp(0, 0); sleep 10; exit } sleep 10`)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	require.NoError(t, cmd.Start())
	sid := cmd.Process.Pid
	HoldLeader(sid)
	var members []int
	defer func() {
		_, _, _ = TerminateSession(sid, 0)
		for _, pid := range members {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		_ = ReapLeader(sid, cmd.Wait)
	}()
	require.Eventually(t, func() bool {
		var err error
		members, err = SessionMembers(sid)
		if err != nil || len(members) != 2 {
			return false
		}
		for _, pid := range members {
			if pgid, err := syscall.Getpgid(pid); err != nil || pid != sid && pgid == sid {
				return false
			}
		}
		return true
	}, 5*time.Second, 20*time.Millisecond, "the child creates its own group")

	groups, err := SignalSessionGroups(sid, syscall.SIGCONT)
	require.NoError(t, err)
	if !PinnedSignalsHeld() {
		assert.Equal(t, []int{sid}, groups, "only the held leader pins its group")
		return
	}
	require.Len(t, groups, 2, "each member is reached through its pidfd")
	assert.Contains(t, groups, sid)
}
