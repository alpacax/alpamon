package file

import (
	"context"
	"errors"
	"io"
	"time"
)

// requestStallTimeout ends one storage request that has stopped moving, early
// enough to replace its connection before the idle limit ends the transfer.
const requestStallTimeout = fileIdleTimeout / 2

var errRequestStalled = errors.New("the connection to storage stopped moving")

// stallGuard cancels one request when no call to touch comes in time.
type stallGuard struct {
	timer *time.Timer
}

func newStallGuard(ctx context.Context) (context.Context, *stallGuard, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	guard := &stallGuard{time.AfterFunc(requestStallTimeout, func() { cancel(errRequestStalled) })}
	return ctx, guard, func() {
		guard.timer.Stop()
		cancel(nil)
	}
}

func (g *stallGuard) touch() { g.timer.Reset(requestStallTimeout) }

// pause stops the clock until the next touch, for while the agent itself is
// what the request waits for.
func (g *stallGuard) pause() { g.timer.Stop() }

// watchedBody is an upload's body over memory the caller will reuse. The
// transport may go on reading after the request has ended, until it calls Close.
type watchedBody struct {
	io.Reader
	moved func()
	close func()
}

func (b watchedBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if n > 0 {
		b.moved()
	}
	return n, err
}

func (b watchedBody) Close() error {
	b.close()
	return nil
}
