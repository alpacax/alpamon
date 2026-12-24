package commandcancel

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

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

func TestTerminateSessionReportsAnUnlistedSession(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	failProcessList(t)
	survivors, signalled, err := TerminateSession(cmd.Process.Pid, 50*time.Millisecond)
	assert.ErrorIs(t, err, ErrEndUnconfirmed)
	assert.False(t, signalled)
	assert.Equal(t, []int{cmd.Process.Pid}, survivors)
}
