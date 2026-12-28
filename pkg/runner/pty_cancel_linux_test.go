package runner

import (
	"context"
	"os/exec"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/creack/pty"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPtyCancelWithoutAProcessListIsUnconfirmed(t *testing.T) {
	registry := &commandCancellations{}
	ctx, open := registry.register(context.Background(), "openpty-id")
	ctx = context.WithValue(ctx, cancellationRegistryKey{}, registry)
	cmd := exec.Command("sleep", "30")
	ptmx, err := pty.Start(cmd)
	require.NoError(t, err)
	pid := cmd.Process.Pid
	commandcancel.HoldLeader(pid)
	pc := &PtyClient{sessionID: "session", cmd: cmd, ptmx: ptmx, manager: NewTerminalManager(nil)}
	pc.TrackCommand(ctx, "openpty-id")
	t.Cleanup(pc.close)
	registry.finish("openpty-id", open)

	t.Setenv("HOST_PROC", t.TempDir())
	registry.cancel("openpty-id")
	pc.close()
	cancelled, survivors := pc.cancelState.Finish()
	assert.False(t, cancelled, "the end was not confirmed")
	assert.Equal(t, []int{pid}, survivors)
}
