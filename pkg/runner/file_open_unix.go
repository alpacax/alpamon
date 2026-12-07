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
	"path/filepath"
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

	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to locate the Alpamon binary: %w", err)
	}
	return copyFileEntrypointWorker(ctx, dst, executable, path, username, result.SysProcAttr)
}

func copyFileEntrypointWorker(ctx context.Context, dst io.Writer, executable, path, username string, attr *syscall.SysProcAttr) error {
	ctx, cancel := common.WithHandlerTimeout(ctx, common.ShellTimeout)
	defer cancel()
	stderr := &fileEntrypointStderr{}
	newCommand := func(executable string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, executable, "file-entrypoint", "--", path)
		cmd.SysProcAttr = attr
		cmd.SysProcAttr.Setsid = true
		cmd.Env = []string{}
		cmd.Stdout = dst
		cmd.Stderr = stderr
		cmd.WaitDelay = time.Second
		return cmd
	}
	cmd := newCommand(executable)
	if err := startFileEntrypoint(ctx, cmd); err != nil {
		var startErr *os.PathError
		if os.Geteuid() != 0 || attr.Credential == nil || !errors.Is(err, os.ErrPermission) ||
			!errors.As(err, &startErr) || startErr.Op != "fork/exec" || startErr.Path != executable {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// A demoted child may be unable to reach the installed binary.
		worker, err := stageFileEntrypointWorker(executable, attr.Credential)
		if err != nil {
			return fmt.Errorf("failed to stage the file entrypoint worker: %w", err)
		}
		defer func() { _ = os.RemoveAll(filepath.Dir(worker)) }()
		cmd = newCommand(worker)
		if err := startFileEntrypoint(ctx, cmd); err != nil {
			return err
		}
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

func stageFileEntrypointWorker(executable string, credential *syscall.Credential) (string, error) {
	_, gid, err := credentialIDs(credential)
	if err != nil {
		return "", err
	}
	source, err := os.OpenFile(executable, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = source.Close() }()
	info, err := source.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("the Alpamon binary is not a regular file")
	}

	dir, err := os.MkdirTemp("/tmp", "alpamon-file-worker-")
	if err != nil {
		return "", err
	}
	worker, err := writeFileEntrypointWorker(dir, source, gid)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return worker, nil
}

func writeFileEntrypointWorker(dir string, source io.Reader, gid int) (string, error) {
	worker := filepath.Join(dir, "alpamon")
	file, err := os.OpenFile(worker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	_, copyErr := io.Copy(file, source)
	closeErr := file.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return "", err
	}
	if err := os.Chown(worker, -1, gid); err != nil {
		return "", err
	}
	if err := os.Chmod(worker, 0510); err != nil {
		return "", err
	}
	if err := os.Chown(dir, -1, gid); err != nil {
		return "", err
	}
	// The target group can traverse the directory and execute the worker.
	// Both remain owned by the agent, which alone can change them.
	if err := os.Chmod(dir, 0710); err != nil {
		return "", err
	}
	return worker, nil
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
