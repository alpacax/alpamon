//go:build !windows

package file

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/alpacax/alpamon/v2/internal/transferio"
)

func runWorkerWithProgress(ctx context.Context, cmd *exec.Cmd) error {
	reader, writer, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("failed to open worker progress pipe: %w", err)
	}
	defer func() { _ = reader.Close() }()
	cmd.ExtraFiles = []*os.File{writer}
	// This marker is the worker's entire environment.
	cmd.Env = []string{transferio.WorkerProgressEnv}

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
	<-done
	return err
}
