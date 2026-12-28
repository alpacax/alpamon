package commandcancel

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/process"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failProcessList makes every read of the process list fail until the returned
// path links to /proc.
func failProcessList(t *testing.T) string {
	t.Helper()
	missing := filepath.Join(t.TempDir(), "proc")
	t.Setenv("HOST_PROC", missing)
	_, err := GroupMembers(os.Getpid())
	require.ErrorIs(t, err, os.ErrNotExist)
	return missing
}

func startGroup(t *testing.T, name string, args ...string) (int, func() syscall.WaitStatus) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())
	wait := func() syscall.WaitStatus {
		_ = cmd.Wait()
		return cmd.ProcessState.Sys().(syscall.WaitStatus)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	return cmd.Process.Pid, wait
}

func TestTerminateGroupSignalsAnUnlistedGroup(t *testing.T) {
	pid, wait := startGroup(t, "sleep", "30")
	failProcessList(t)
	survivors, signalled, err := TerminateGroup(pid, 50*time.Millisecond)
	assert.ErrorIs(t, err, ErrEndUnconfirmed)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.True(t, signalled)
	assert.Equal(t, []int{pid}, survivors, "the leader stands for the members that could not be listed")
	assert.Equal(t, syscall.SIGTERM, wait().Signal())
}

func TestTerminateGroupConfirmsOnceTheListIsBack(t *testing.T) {
	pid, wait := startGroup(t, "sleep", "30")
	missing := failProcessList(t)
	linked := make(chan error, 1)
	time.AfterFunc(100*time.Millisecond, func() { linked <- os.Symlink("/proc", missing) })
	survivors, signalled, err := TerminateGroup(pid, GracePeriod)
	require.NoError(t, <-linked)
	require.NoError(t, err)
	assert.True(t, signalled)
	assert.Empty(t, survivors)
	assert.Equal(t, syscall.SIGTERM, wait().Signal())
}

func TestTerminateGroupSendsNothingToAnEmptyGroup(t *testing.T) {
	pid, _ := startGroup(t, "true")
	require.NoError(t, WaitExited(pid))
	survivors, signalled, err := TerminateGroup(pid, 50*time.Millisecond)
	require.NoError(t, err)
	assert.False(t, signalled)
	assert.Empty(t, survivors)
}

// startSession starts a session leader and a member in a group of its own, both
// sleeping, and returns their PIDs. The member is not this process's child, so
// its PID can be reused: only a pidfd is kept to end it.
func startSession(t *testing.T) (leader, member int) {
	t.Helper()
	if !PinnedSignalsHeld() {
		t.Skip("this kernel has no pidfd")
	}
	cmd := exec.Command("perl", "-e", `if (fork() == 0) { setpgrp(0, 0); exec "sleep", "30" } exec "sleep", "30"`)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	require.NoError(t, cmd.Start())
	leader = cmd.Process.Pid
	HoldLeader(leader)
	memberFD := -1
	t.Cleanup(func() {
		if memberFD >= 0 {
			_ = linuxPidfd.send(memberFD, syscall.SIGKILL)
			_ = linuxPidfd.close(memberFD)
		}
		_ = cmd.Process.Kill()
		_ = ReapLeader(leader, cmd.Wait)
	})
	require.Eventually(t, func() bool {
		members, err := SessionMembers(leader)
		if err != nil || len(members) != 2 {
			return false
		}
		other := members[0] + members[1] - leader
		fd, err := linuxPidfd.open(other)
		if err != nil {
			return false
		}
		// Checked after the open, so the pidfd holds the process that was checked.
		if !sessionMemberOf(leader, other, other, systemPinnedSignalOps()) || !isChildOf(other, leader) {
			_ = linuxPidfd.close(fd)
			return false
		}
		member, memberFD = other, fd
		return true
	}, 5*time.Second, 20*time.Millisecond, "the member creates its own group")
	return leader, member
}

func isChildOf(pid, parent int) bool {
	p, err := process.NewProcess(int32(pid))
	if err != nil {
		return false
	}
	ppid, err := p.Ppid()
	return err == nil && int(ppid) == parent
}

func assertRuns(t *testing.T, pid int) {
	t.Helper()
	state, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	require.NoError(t, err)
	assert.NotContains(t, string(state), ") Z ", "process %d has exited", pid)
}

func TestTerminateSessionSignalsOnlyTheLeadersGroupOfAnUnlistedSession(t *testing.T) {
	leader, member := startSession(t)
	failProcessList(t)
	survivors, signalled, err := TerminateSession(leader, 50*time.Millisecond)
	assert.ErrorIs(t, err, ErrEndUnconfirmed)
	assert.True(t, signalled)
	assert.Equal(t, []int{leader}, survivors, "the leader stands for the members that could not be listed")
	exited := make(chan error, 1)
	go func() { exited <- WaitExited(leader) }()
	select {
	case err := <-exited:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		assert.Fail(t, "the leader's group was not signalled")
	}
	assertRuns(t, member)
}

// An unmounted /proc is an empty directory: it opens, and lists no process.
func TestTerminationTreatsAnEmptyProcessListAsFailed(t *testing.T) {
	for _, tt := range []struct {
		name      string
		terminate func(int, time.Duration) ([]int, bool, error)
	}{
		{name: "group", terminate: TerminateGroup},
		{name: "session", terminate: TerminateSession},
	} {
		t.Run(tt.name, func(t *testing.T) {
			leader, _ := startSession(t)
			t.Setenv("HOST_PROC", t.TempDir())
			survivors, signalled, err := tt.terminate(leader, 50*time.Millisecond)
			assert.ErrorIs(t, err, ErrEndUnconfirmed)
			assert.True(t, signalled)
			assert.Equal(t, []int{leader}, survivors)
		})
	}
}

func TestTerminateSessionSendsNothingWithoutAListOrAHeldLeader(t *testing.T) {
	leader, member := startSession(t)
	failProcessList(t)
	// Forget the leader without reaping it.
	require.NoError(t, ReapLeader(leader, func() error { return nil }))
	survivors, signalled, err := TerminateSession(leader, 50*time.Millisecond)
	assert.ErrorIs(t, err, ErrEndUnconfirmed)
	assert.False(t, signalled)
	assert.Equal(t, []int{leader}, survivors)
	assertRuns(t, leader)
	assertRuns(t, member)
}

func TestHangupSessionSendsNothingWithoutAList(t *testing.T) {
	leader, member := startSession(t)
	failProcessList(t)
	assert.ErrorIs(t, HangupSession(leader), os.ErrNotExist)
	assertRuns(t, leader)
	assertRuns(t, member)
}
