package common

import "context"

type processStartGuardKey struct{}

// WithProcessStartGuard binds a guard that rechecks whether a process may start.
// A successful guard holds its permission until the returned release is called
// after process ownership is registered, or when startup fails.
func WithProcessStartGuard(ctx context.Context, guard func() (release func(), err error)) context.Context {
	return context.WithValue(ctx, processStartGuardKey{}, guard)
}

// ProcessStartGuardFromContext returns the process start guard bound to ctx.
func ProcessStartGuardFromContext(ctx context.Context) func() (release func(), err error) {
	guard, _ := ctx.Value(processStartGuardKey{}).(func() (func(), error))
	return guard
}

type processLaunchCheckKey struct{}

// WithProcessLaunchCheck binds an in-memory check to run immediately before each launch attempt.
func WithProcessLaunchCheck(ctx context.Context, check func() error) context.Context {
	return context.WithValue(ctx, processLaunchCheckKey{}, check)
}

// ProcessLaunchCheckFromContext returns the optional check for a launch attempt.
func ProcessLaunchCheckFromContext(ctx context.Context) func() error {
	check, _ := ctx.Value(processLaunchCheckKey{}).(func() error)
	return check
}
