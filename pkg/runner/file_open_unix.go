//go:build !windows

package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"golang.org/x/sys/unix"
)

const (
	fileEntrypointMissing    = "no such file or directory"
	fileEntrypointDenied     = "permission denied"
	fileEntrypointNotRegular = "not a regular file"
	fileEntrypointErrno      = "errno "
)

var errFileEntrypointNotRegular = errors.New(fileEntrypointNotRegular)

type fileEntrypointStderr struct {
	data      [128]byte
	size      int
	truncated bool
}

func (s *fileEntrypointStderr) Write(p []byte) (int, error) {
	n := copy(s.data[s.size:], p)
	s.size += n
	s.truncated = s.truncated || n < len(p)
	return len(p), nil
}

func (s *fileEntrypointStderr) reason() string {
	if s.truncated || s.size == 0 || s.data[s.size-1] != '\n' {
		return ""
	}
	reason := string(s.data[:s.size-1])
	switch reason {
	case fileEntrypointMissing, fileEntrypointDenied, fileEntrypointNotRegular:
		return reason
	}
	code, ok := strings.CutPrefix(reason, fileEntrypointErrno)
	if !ok {
		return ""
	}
	errno, err := strconv.ParseUint(code, 10, 31)
	if err != nil || errno == 0 {
		return ""
	}
	return syscall.Errno(errno).Error()
}

// O_NONBLOCK lets the descriptor check reject a FIFO without waiting for a writer.
func copyFileEntrypoint(dst io.Writer, path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0) // lgtm[go/path-injection]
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
		return fmt.Errorf("%s is %w", path, errFileEntrypointNotRegular)
	}
	_, err = io.Copy(dst, io.LimitReader(source, maxVerifiedFileSize+1))
	return err
}

// RunFileEntrypointWorker reports file errors as fixed reasons or errno codes on stderr.
func RunFileEntrypointWorker(dst, stderr io.Writer, path string) error {
	err := copyFileEntrypoint(dst, path)
	var errno syscall.Errno
	var reason string
	switch {
	case errors.Is(err, os.ErrNotExist):
		reason = fileEntrypointMissing
	case errors.Is(err, os.ErrPermission):
		reason = fileEntrypointDenied
	case errors.Is(err, errFileEntrypointNotRegular):
		reason = fileEntrypointNotRegular
	case errors.As(err, &errno):
		reason = fileEntrypointErrno + strconv.FormatUint(uint64(errno), 10)
	default:
		return err
	}
	_, _ = fmt.Fprintln(stderr, reason)
	return err
}

func copyFileEntrypointAs(ctx context.Context, dst io.Writer, path, username, groupname string) error {
	if credentials := common.CommandCredentialsFromContext(ctx); credentials != nil {
		return copyFileEntrypointWithCredentials(ctx, dst, path, username, credentials)
	}
	if username == "" {
		return copyFileEntrypoint(dst, path)
	}
	if username == "root" {
		if os.Geteuid() != 0 {
			return fmt.Errorf("agent cannot read the entrypoint as root")
		}
		return copyFileEntrypoint(dst, path)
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
		return copyFileEntrypoint(dst, path)
	}
	return copyFileEntrypointWithCredentials(ctx, dst, path, username, result.SysProcAttr)
}

func copyFileEntrypointWithCredentials(ctx context.Context, dst io.Writer, path, username string, attr *syscall.SysProcAttr) error {
	executable, err := utils.SelfExecPath()
	if err != nil {
		return fmt.Errorf("failed to locate the Alpamon binary: %w", err)
	}
	return copyFileEntrypointWorker(ctx, dst, executable, path, username, attr)
}

func copyFileEntrypointWorker(ctx context.Context, dst io.Writer, executable, path, username string, attr *syscall.SysProcAttr) error {
	ctx, cancel := common.WithHandlerTimeout(ctx, common.ShellTimeout)
	defer cancel()
	stderr := &fileEntrypointStderr{}
	cmd := exec.CommandContext(ctx, executable, "file-entrypoint", "--", path)
	workerAttr := *attr
	workerAttr.Setsid = true
	cmd.SysProcAttr = &workerAttr
	cmd.Env = []string{}
	cmd.Stdout = dst
	cmd.Stderr = stderr
	cmd.WaitDelay = time.Second
	if err := startFileEntrypoint(ctx, cmd, username); err != nil {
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
		var exitStatus *exec.ExitError
		if errors.As(waitErr, &exitStatus) && exitStatus.ExitCode() == 1 {
			if reason := stderr.reason(); reason != "" {
				return fmt.Errorf("could not read %q as %s: %s", path, username, reason)
			}
		}
		return fmt.Errorf("could not read %q as %s: %w", path, username, waitErr)
	}
	return nil
}

func startFileEntrypoint(ctx context.Context, cmd *exec.Cmd, username string) error {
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
		if runtime.GOOS == "darwin" && errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("run-as account %s cannot reach the Alpamon binary at %q: %w", username, cmd.Path, err)
		}
		return err
	}
	commandcancel.HoldLeader(cmd.Process.Pid)
	if observe := common.ProcessObserverFromContext(ctx); observe != nil {
		observe("", cmd.Process.Pid)
	}
	return nil
}
