package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/shirou/gopsutil/v4/process"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// heldChild keeps a child that other code reaps, so its PID can be reused, by a pidfd.
type heldChild struct {
	pid, fd int
	err     error
}

// holdChild must run while pid is certain to be an unreaped child.
func holdChild(pid int) heldChild {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return heldChild{pid: pid, fd: -1, err: err}
	}
	p, err := process.NewProcess(int32(pid))
	if err == nil {
		var parent int32
		parent, err = p.Ppid()
		if err == nil && int(parent) != os.Getpid() {
			err = fmt.Errorf("process %d is a child of %d", pid, parent)
		}
	}
	return heldChild{pid: pid, fd: fd, err: err}
}

func (c heldChild) exitedWithin(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		fds := []unix.PollFd{{Fd: int32(c.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int(max(0, time.Until(deadline)).Milliseconds()))
		if !errors.Is(err, unix.EINTR) {
			return err == nil && n == 1
		}
	}
}

func TestRemoteCancelReportsAnUnconfirmedEnd(t *testing.T) {
	for _, tt := range []struct {
		name          string
		sessionLeader bool
	}{
		{name: "group"},
		{name: "session", sessionLeader: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if !commandcancel.PinnedSignalsHeld() {
				t.Skip("this kernel has no pidfd")
			}
			ctx, state := commandcancel.NewContext(context.Background())
			cmd := exec.CommandContext(ctx, "sleep", "30")
			cleanup, err := configureProcessTreeCleanup(cmd, tt.sessionLeader)
			require.NoError(t, err)
			started := make(chan heldChild, 1)
			done := make(chan error, 1)
			go func() {
				_, err := runTrackedProcessCommand(ctx, cmd, cleanup, nil, func(pid int) { started <- holdChild(pid) }, "unlisted", state, 100*time.Millisecond)
				done <- err
			}()
			child := <-started
			t.Cleanup(func() {
				if child.err == nil {
					_ = unix.PidfdSendSignal(child.fd, syscall.SIGKILL, nil, 0)
				}
				if child.fd >= 0 {
					_ = unix.Close(child.fd)
				}
			})
			require.NoError(t, child.err)

			// The process list is read from here, so every read of it fails.
			missing := filepath.Join(t.TempDir(), "proc")
			require.NoDirExists(t, missing)
			t.Setenv("HOST_PROC", missing)
			state.Cancel()
			select {
			case err := <-done:
				assert.ErrorIs(t, err, os.ErrNotExist)
			case <-time.After(3 * time.Second):
				t.Fatal("cancel did not finish")
			}

			cancelled, survivors := state.Finish()
			assert.False(t, cancelled, "an end that was not confirmed is not reported as a cancelled command")
			assert.Equal(t, []int{child.pid}, survivors, "the report must say that the command may still run")
			assert.True(t, child.exitedWithin(time.Second), "the command was not signalled")
		})
	}
}
