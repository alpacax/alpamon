package runner

import (
	"context"
	"os/exec"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/gorilla/websocket"
)

// ChildGrant returns the grant for one more connection. What a command opens
// belongs to the connection that delivered the command. Anything else, such as a
// Unix terminal that reconnects, gets the current grant and waits briefly for a
// primary connection that is being replaced. A Windows terminal does not reconnect:
// it ends with its connection. The grant is nil when unprotected.
func ChildGrant(ctx context.Context) (*agentlease.Grant, error) {
	if grant := agentlease.FromContext(ctx); grant != nil {
		if !grant.Live() {
			return nil, errGrantEnded
		}
		return grant, nil
	}
	ctx, cancel := context.WithTimeout(ctx, scheduler.DefaultRequestTimeout)
	defer cancel()
	return agentlease.Agent.Wait(ctx)
}

// closeWithGrant closes conn when the grant it was opened under ends, unless
// ctx ends first.
func closeWithGrant(ctx context.Context, grant *agentlease.Grant, conn *websocket.Conn) {
	if grant == nil {
		return
	}
	context.AfterFunc(ctx, grant.OnEnd(func() { _ = conn.Close() }))
}

// StopFtpWorkerWithGrant stops the worker that runs cmd when grant ends. Call
// the returned function once the worker has exited.
func StopFtpWorkerWithGrant(grant *agentlease.Grant, sessionID string, cmd *exec.Cmd) (forget func()) {
	return grant.OnEnd(func() {
		activeFtpWorkersMu.Lock()
		worker := activeFtpWorkers[sessionID]
		activeFtpWorkersMu.Unlock()
		if worker != nil && worker.cmd == cmd {
			safego.Go("FTP worker stop", func() { stopFtpWorker(worker) }, nil)
		}
	})
}
