//go:build !windows

package executor

import (
	"context"
	"errors"
	"os/exec"
	"sync"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/commandgroup"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/stretchr/testify/require"
)

func TestAfterStartPanicReleasesStartLock(t *testing.T) {
	var lock sync.RWMutex
	var acquired bool
	ctx := commandgroup.WithStartHook(t.Context(), func(string) func() {
		lock.Lock()
		acquired = true
		return lock.Unlock
	})
	binary, err := exec.LookPath("true")
	require.NoError(t, err)
	cmd := exec.CommandContext(ctx, binary)
	// A nil cleanup panics inside afterStart. Its Unix close method is a no-op.
	require.Panics(t, func() { _, _ = runTrackedCommand(ctx, cmd, nil, nil, nil, "") })
	require.NotNil(t, cmd.Process)
	require.NoError(t, cmd.Wait())
	require.True(t, acquired, "the start hook must acquire the lock")
	require.True(t, lock.TryLock())
	lock.Unlock()
}

func TestRefusedCommandDoesNotPrepareOrPublishSudoRoute(t *testing.T) {
	refused := errors.New("work session start refused")
	ctx := common.WithProcessStartGuard(t.Context(), func() (func(), error) {
		return nil, refused
	})
	ctx = commandgroup.WithPreparation(ctx, func(ctx context.Context) context.Context {
		t.Error("prepared a cgroup after admission refused")
		return ctx
	})
	ctx = common.WithProcessObserver(ctx, func(string, int) {
		t.Error("observed a process after admission refused")
	})
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "exit 0")
	_, err := NewExecutor().runCommand(ctx, cmd, "guarded", func(int) {
		t.Error("published a route after admission refused")
	}, nil)
	require.ErrorIs(t, err, refused)
	require.Nil(t, cmd.Process)
}

func TestObserverFailureLeavesNoSudoRoute(t *testing.T) {
	ctx := common.WithProcessStartGuard(t.Context(), func() (func(), error) {
		return func() {}, nil
	})
	ctx = common.WithProcessObserver(ctx, func(string, int) {
		panic("observer failed")
	})
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "exit 0")
	_, err := NewExecutor().runCommand(ctx, cmd, "guarded", func(int) {
		t.Error("published a route after process observation failed")
	}, nil)
	require.NoError(t, err)
}

func TestReleasePIDIsPublishedBeforeWorkSessionObservation(t *testing.T) {
	var published int
	ctx := commandgroup.WithReleasePublication(t.Context(), func(pid int) {
		published = pid
	})
	ctx = common.WithProcessObserver(ctx, func(_ string, pid int) {
		require.Equal(t, pid, published, "release-recognized requests must see the PID during observation")
	})
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "exit 0")
	_, err := NewExecutor().runCommand(ctx, cmd, "guarded", nil, nil)
	require.NoError(t, err)
	require.Positive(t, published)
}
