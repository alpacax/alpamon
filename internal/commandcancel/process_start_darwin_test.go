package commandcancel

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/shirou/gopsutil/v4/process"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func reapedPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())
	return cmd.Process.Pid
}

func TestStartTimeReportsAProcessThatExitsAfterTheExistenceCheckAsGone(t *testing.T) {
	// Stands in for a handle NewProcess returned just before the process was reaped.
	opened := &process.Process{Pid: int32(reapedPID(t))}

	_, err := createTime(opened)

	require.Error(t, err)
	assert.True(t, processGone(err), "an exited process is gone, not unreadable: %v", err)
}

func TestLookupErrorNeedsAConfirmedExit(t *testing.T) {
	exited := reapedPID(t)
	for _, tc := range []struct {
		name string
		pid  int
		err  error
		want error
	}{
		{"exited process", exited, syscall.EIO, errors.Join(syscall.EIO, syscall.ESRCH)},
		{"live process that cannot be read", os.Getpid(), syscall.EIO, syscall.EIO},
		{"another failure for an exited process", exited, syscall.EACCES, syscall.EACCES},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, LookupError(tc.pid, tc.err))
		})
	}
}
