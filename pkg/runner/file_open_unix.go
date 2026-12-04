//go:build !windows

package runner

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"golang.org/x/sys/unix"
)

// CopyFileEntrypoint copies the submitted file with the worker's credentials.
// O_NONBLOCK lets the descriptor check reject a FIFO without waiting for a writer.
func CopyFileEntrypoint(dst io.Writer, path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0) // lgtm[go/path-injection]
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	source := os.NewFile(uintptr(fd), path)
	defer func() { _ = source.Close() }()

	info, err := source.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	_, err = io.Copy(dst, io.LimitReader(source, maxVerifiedFileSize+1))
	return err
}

func copyFileEntrypointAs(ctx context.Context, dst io.Writer, path, username, groupname string) error {
	if username == "" {
		return CopyFileEntrypoint(dst, path)
	}
	if username == "root" {
		if os.Geteuid() != 0 {
			return fmt.Errorf("agent cannot read the entrypoint as root")
		}
		return CopyFileEntrypoint(dst, path)
	}
	result, err := utils.Demote(username, groupname, utils.DemoteOptions{ValidateGroup: true})
	if err != nil {
		return err
	}
	if result == nil {
		target, err := user.Lookup(username)
		if err != nil {
			return fmt.Errorf("failed to resolve the file entrypoint account: %w", err)
		}
		if target.Uid != strconv.Itoa(os.Geteuid()) {
			return fmt.Errorf("agent cannot read the entrypoint as %s", username)
		}
		return CopyFileEntrypoint(dst, path)
	}

	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to locate the Alpamon binary: %w", err)
	}
	return copyFileEntrypointWorker(ctx, dst, executable, path, username, result.SysProcAttr)
}

func copyFileEntrypointWorker(ctx context.Context, dst io.Writer, executable, path, username string, attr *syscall.SysProcAttr) error {
	ctx, cancel := common.WithHandlerTimeout(ctx, common.ShellTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "file-entrypoint", "--", path)
	cmd.SysProcAttr = attr
	cmd.SysProcAttr.Setsid = true
	cmd.Env = []string{}
	cmd.Stdout = dst
	cmd.WaitDelay = time.Second
	if err := startFileEntrypoint(ctx, cmd); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	exitErr := commandcancel.WaitExited(pid)
	if exitErr != nil {
		_ = cmd.Process.Kill()
	}
	waitErr := commandcancel.ReapLeader(pid, cmd.Wait)
	if err := ctx.Err(); err != nil {
		return err
	}
	if exitErr != nil {
		return fmt.Errorf("failed to wait for the file entrypoint worker: %w", exitErr)
	}
	if waitErr != nil {
		return fmt.Errorf("could not read %q as %s: %w", path, username, waitErr)
	}
	return nil
}

func startFileEntrypoint(ctx context.Context, cmd *exec.Cmd) error {
	if guard := common.ProcessStartGuardFromContext(ctx); guard != nil {
		release, err := guard()
		if err != nil {
			return err
		}
		if release != nil {
			defer release()
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	commandcancel.HoldLeader(cmd.Process.Pid)
	if observe := common.ProcessObserverFromContext(ctx); observe != nil {
		observe("", cmd.Process.Pid)
	}
	return nil
}
