package runner

import (
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestLookupsOfAnEndedProcess(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	require.NoError(t, cmd.Start())
	pid := cmd.Process.Pid
	parent, err := processParent(pid)
	assert.NoError(t, err)
	assert.Equal(t, os.Getpid(), parent)
	require.NoError(t, cmd.Process.Kill())
	_ = cmd.Wait()

	for name, lookup := range map[string]func() error{
		"state":  func() error { _, err := processState(pid); return err },
		"start":  func() error { _, err := processStartTime(pid); return err },
		"parent": func() error { _, err := processParent(pid); return err },
	} {
		err := lookup()
		assert.ErrorIs(t, err, unix.ESRCH, name)
		assert.True(t, processGone(err), name)
	}
	assert.False(t, processGone(unix.EIO), "a failed read does not tell that a process is gone")
}
