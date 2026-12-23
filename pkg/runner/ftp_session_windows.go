package runner

import (
	"context"
	"os/exec"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
)

// LeaseFtpWorker adds the lease to the settings of a worker. On Windows the worker
// runs as the same account as the agent, so it opens the session itself.
func LeaseFtpWorker(_ context.Context, _ *exec.Cmd, settings FtpWorkerConfig, grant *agentlease.Grant) (FtpWorkerConfig, func(started bool), error) {
	settings.Header = grant.Apply(nil)
	return settings, func(bool) {}, nil
}
