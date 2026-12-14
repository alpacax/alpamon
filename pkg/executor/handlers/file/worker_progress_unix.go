//go:build !windows

package file

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/alpacax/alpamon/v2/internal/transferio"
)

func runWorkerWithProgress(ctx context.Context, cmd *exec.Cmd) error {
	reader, writer, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("failed to open worker progress pipe: %w", err)
	}
	defer func() { _ = reader.Close() }()
	cmd.ExtraFiles = []*os.File{writer}
	// The run-as user can read the worker's environment through /proc.
	// Pass only the progress marker so the agent's environment stays private.
	cmd.Env = []string{transferio.WorkerProgressEnv + "=1"}

	err = cmd.Start()
	_ = writer.Close()
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = reader.Close() })
	defer stop()
	progress := transferProgress(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(io.Discard, transferio.Reader(context.Background(), reader, progress))
	}()
	err = cmd.Wait()
	// Let the reader drain queued heartbeats without waiting for a retained writer to close.
	if deadlineErr := reader.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); deadlineErr != nil {
		_ = reader.Close()
	}
	<-done
	return err
}
