package executor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRemoteCancelReportsAnUnconfirmedEnd(t *testing.T) {
	for _, tt := range []struct {
		name          string
		sessionLeader bool
		// A session's members are only signalled one by one, so a failed list
		// leaves nothing to signal.
		signalled bool
	}{
		{name: "group", signalled: true},
		{name: "session", sessionLeader: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, state := commandcancel.NewContext(context.Background())
			cmd := exec.CommandContext(ctx, "sleep", "30")
			cleanup, err := configureProcessTreeCleanup(cmd, tt.sessionLeader)
			require.NoError(t, err)
			started := make(chan int, 1)
			done := make(chan error, 1)
			go func() {
				_, err := runTrackedProcessCommand(ctx, cmd, cleanup, nil, func(pid int) { started <- pid }, "unlisted", state, 100*time.Millisecond)
				done <- err
			}()
			pid := <-started
			exited := make(chan struct{})
			go func() { _ = commandcancel.WaitExited(pid); close(exited) }()
			t.Cleanup(func() {
				select {
				case <-exited:
				default:
					_ = syscall.Kill(pid, syscall.SIGKILL)
					<-exited
				}
			})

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
			assert.Equal(t, []int{pid}, survivors, "the report must say that the command may still run")
			if tt.signalled {
				select {
				case <-exited:
				case <-time.After(time.Second):
					assert.Fail(t, "the group was not signalled")
				}
				return
			}
			select {
			case <-exited:
				assert.Fail(t, "a session member was signalled without a list")
			default:
			}
		})
	}
}
