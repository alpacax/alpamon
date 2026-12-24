package utils

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// UntilSignal ends the context at a signal that would end this command. While the
// agent is stopped, the command has to live on to start it: the end of the agent
// closes its Websh sessions, and then a pipe to another program breaks too.
func UntilSignal(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
}
