package commandgroup

import (
	"context"
	"os/exec"
)

type prepareKey struct{}

// WithPreparation registers cgroup preparation to run after process admission.
func WithPreparation(ctx context.Context, prepare func(context.Context) context.Context) context.Context {
	return context.WithValue(ctx, prepareKey{}, prepare)
}

func PrepareAdmitted(ctx context.Context) context.Context {
	if prepare, ok := ctx.Value(prepareKey{}).(func(context.Context) context.Context); ok {
		return prepare(ctx)
	}
	return ctx
}

type releasePublicationKey struct{}

// WithReleasePublication installs the release's PID registration callback.
func WithReleasePublication(ctx context.Context, publish func(int)) context.Context {
	return context.WithValue(ctx, releasePublicationKey{}, publish)
}

func ReleasePublication(ctx context.Context) func(int) {
	publish, _ := ctx.Value(releasePublicationKey{}).(func(int))
	return publish
}

type startKey struct{}

// WithStartHook installs a hook that opens the PID publication window and
// returns a function to close it, including on a failed start.
func WithStartHook(ctx context.Context, begin func(uid string) func()) context.Context {
	return context.WithValue(ctx, startKey{}, begin)
}

func BeginStart(ctx context.Context, cmd *exec.Cmd) func() {
	if begin, ok := ctx.Value(startKey{}).(func(string) func()); ok {
		return begin(startUID(cmd))
	}
	return func() {}
}

type groupFallbackKey struct{}

// WithGroupFallback lets the tracker retire a reservation before a launch
// retries without its cgroup.
func WithGroupFallback(ctx context.Context, fallback func()) context.Context {
	return context.WithValue(ctx, groupFallbackKey{}, fallback)
}

// A failed Start consumes exec.Cmd. A kernel without clone-into-cgroup
// support can still launch under the synchronized PID and ancestor tracker.
func StartCommand(ctx context.Context, cmd *exec.Cmd, start func(*exec.Cmd) error) (*exec.Cmd, error) {
	err := start(cmd)
	if !Unsupported(cmd, err) {
		return cmd, err
	}
	if fallback, ok := ctx.Value(groupFallbackKey{}).(func()); ok {
		fallback()
	}
	retry := exec.CommandContext(ctx, cmd.Path)
	retry.Path, retry.Args, retry.Dir, retry.Env = cmd.Path, cmd.Args, cmd.Dir, cmd.Env
	retry.Stdin, retry.Stdout, retry.Stderr = cmd.Stdin, cmd.Stdout, cmd.Stderr
	retry.ExtraFiles, retry.SysProcAttr = cmd.ExtraFiles, cmd.SysProcAttr
	retry.Cancel = nil
	return retry, start(retry)
}
