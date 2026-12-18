//go:build !windows

package file

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/utils"
)

// extractWorkerCommand is the alpamon subcommand that extracts the archive.
// See cmd/alpamon/command/extract.
const extractWorkerCommand = "extract"

// extractZipAs extracts the archive at srcPath into destDir. With demotion
// active the work happens in a child process carrying the requesting user's
// credentials, so every file and directory it creates belongs to that user, it
// cannot write over a path the user has no rights to, and the source open and
// unlink resolve as the user rather than as the agent. Without demotion it
// runs the same code in-process, because there is no identity to drop to.
//
// srcPath is passed rather than an open descriptor on purpose: opening it here
// would make the agent resolve a path the requesting user controls, and
// O_NOFOLLOW only covers the final component.
func extractZipAs(ctx context.Context, srcPath, destDir string, sysProcAttr *syscall.SysProcAttr, overwrite bool) error {
	if sysProcAttr == nil {
		var status bytes.Buffer
		if utils.RunExtractWorkerWithOverwrite(ctx, srcPath, destDir, &status, transferProgress(ctx), overwrite) != 0 {
			return extractFailure(status.String())
		}
		return nil
	}

	executable, err := utils.SelfExecPath()
	if err != nil {
		return fmt.Errorf("failed to locate the alpamon binary: %w", err)
	}

	cmd := exec.CommandContext(ctx, executable, extractWorkerCommand, srcPath, destDir, strconv.FormatBool(overwrite))
	cmd.SysProcAttr = sysProcAttr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = time.Second
	status := &stderrCap{cap: stderrCapSize}
	cmd.Stderr = status
	if runErr := runWorkerWithProgress(ctx, cmd); runErr != nil {
		if msg := strings.TrimSpace(status.buf.String()); msg != "" {
			return fmt.Errorf("%w: %s", runErr, msg)
		}
		return runErr
	}
	return nil
}

// extractFailure turns the worker's status stream into an error, so a non-zero
// result never reaches the caller as an error carrying no message.
func extractFailure(status string) error {
	if msg := strings.TrimSpace(status); msg != "" {
		return errors.New(msg)
	}
	return errors.New("extraction failed without reporting a reason")
}
