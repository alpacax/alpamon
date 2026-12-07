package file

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/alpacax/alpamon/v2/internal/transferio"
)

const fileIdleTimeout = time.Minute

var errFileIdle = errors.New("file transfer idle timeout")

type idleWatchdog struct {
	context.Context
	start time.Time
	last  atomic.Int64
}

func newIdleWatchdog(ctx context.Context, idle time.Duration) (*idleWatchdog, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	w := &idleWatchdog{Context: ctx, start: time.Now()}
	timer := time.NewTimer(idle)
	go func() {
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				last := w.last.Load()
				remaining := idle - (time.Since(w.start) - time.Duration(last))
				// Claim expiration only if no I/O advanced last after the read.
				if remaining <= 0 && w.last.CompareAndSwap(last, -1) {
					cancel(errFileIdle)
					return
				}
				timer.Reset(max(remaining, 0))
			}
		}
	}()
	return w, func() { cancel(nil) }
}

func (w *idleWatchdog) Touch() {
	now := int64(time.Since(w.start))
	for last := w.last.Load(); last >= 0 && now > last; last = w.last.Load() {
		if w.last.CompareAndSwap(last, now) {
			return
		}
	}
}

func copyTransfer(ctx context.Context, dst io.Writer, src io.Reader) error {
	progress := transferProgress(ctx)
	_, err := io.Copy(transferio.Writer(ctx, dst, progress), transferio.Reader(ctx, src, progress))
	return err
}

// File transfer stages receive the watchdog itself. Capture its progress callback
// before deriving a context for an operation.
func transferProgress(ctx context.Context) func(int) {
	if w, ok := ctx.(*idleWatchdog); ok {
		return func(n int) {
			if n > 0 {
				w.Touch()
			}
		}
	}
	return nil
}
