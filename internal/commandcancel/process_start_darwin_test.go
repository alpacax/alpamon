package commandcancel

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestProcessStartTimeOfAnEndedProcess(t *testing.T) {
	before := time.Now().Add(-time.Second)
	cmd := exec.Command("sleep", "60")
	require.NoError(t, cmd.Start())
	started, err := ProcessStartTime(cmd.Process.Pid)
	assert.NoError(t, err)
	assert.WithinRange(t, time.UnixMilli(started), before, time.Now().Add(time.Second))
	require.NoError(t, cmd.Process.Kill())
	_ = cmd.Wait()

	_, err = ProcessInfo(cmd.Process.Pid)
	assert.ErrorIs(t, err, unix.ESRCH)
	_, err = ProcessStartTime(cmd.Process.Pid)
	assert.ErrorIs(t, err, unix.ESRCH)
	assert.True(t, processGone(err))

	info, err := ProcessInfo(os.Getpid())
	require.NoError(t, err)
	assert.EqualValues(t, os.Getpid(), info.Proc.P_pid)
}
