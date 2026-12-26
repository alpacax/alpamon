//go:build !windows

package file

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

var fileHelperCommand = exec.CommandContext

// errCapReader records the last non-EOF read error so it survives broken-pipe overwrites.
type errCapReader struct {
	r   io.Reader
	err error
}

func (e *errCapReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF {
		e.err = err
	}
	return n, err
}

// readFileAs reads a file, using a demoted cat process when privilege demotion is active.
func readFileAs(ctx context.Context, path string, sysProcAttr *syscall.SysProcAttr) (io.ReadCloser, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if sysProcAttr == nil {
		f, err := os.Open(path)
		if err != nil {
			return nil, 0, err
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, 0, err
		}
		return f, st.Size(), nil
	}
	size, err := fileSizeAs(ctx, path, sysProcAttr)
	if err != nil {
		return nil, 0, err
	}
	env, err := fileHelperEnvironment(sysProcAttr)
	if err != nil {
		return nil, 0, err
	}
	cmd := fileHelperCommand(ctx, "/bin/cat", "--", path)
	cmd.SysProcAttr = sysProcAttr
	cmd.Env = env
	// Pipe writes can complete only as the reader drains the buffer, so the
	// parent's cat reads track disk progress to within one pipe buffer.
	rc, err := newCmdReadCloser(cmd)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to start cat: %w", err)
	}
	return rc, size, nil
}

// fileSizeAs returns the size of a file, with the requested credentials.
func fileSizeAs(ctx context.Context, path string, sysProcAttr *syscall.SysProcAttr) (int64, error) {
	if sysProcAttr == nil {
		info, err := os.Stat(path)
		if err != nil {
			return 0, err
		}
		return info.Size(), nil
	}
	env, err := fileHelperEnvironment(sysProcAttr)
	if err != nil {
		return 0, err
	}
	statArgs := []string{"-L", "-c", "%s", "--", path}
	if runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" {
		statArgs = []string{"-L", "-f", "%z", "--", path}
	}
	stat := fileHelperCommand(ctx, "/usr/bin/stat", statArgs...)
	stat.SysProcAttr = sysProcAttr
	stat.Env = env
	output, err := stat.Output()
	if err != nil {
		return 0, fmt.Errorf("failed to stat source file: %w", err)
	}
	size, err := strconv.ParseInt(strings.TrimSpace(string(output)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("failed to parse source file size: %w", err)
	}
	return size, nil
}

// firstMissingAncestor returns the highest ancestor of dir that mkdir -p would create,
// or "" when dir exists or its state is unknown.
func firstMissingAncestor(dir string) string {
	missing := ""
	cur := dir
	for {
		if _, err := os.Lstat(cur); err == nil {
			return missing
		} else if !os.IsNotExist(err) {
			return ""
		}
		missing = cur
		parent := filepath.Dir(cur)
		if parent == cur {
			return missing
		}
		cur = parent
	}
}

// removeTemporaryAsRequester retries cleanup when a worker could not run its deferred cleanup.
func removeTemporaryAsRequester(ctx context.Context, path string, sysProcAttr *syscall.SysProcAttr) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	cmd := fileHelperCommand(ctx, "/bin/rm", "-f", "--", path)
	cmd.SysProcAttr = sysProcAttr
	cmd.Env = []string{}
	_ = cmd.Run()
	if ctx.Err() != nil {
		log.Warn().Err(ctx.Err()).Msg("Temporary file removal timed out")
	}
}

func recoverCopyAsRequester(ctx context.Context, executable, path, identity string, attr *syscall.SysProcAttr) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	cmd := fileHelperCommand(ctx, executable, transferio.WriteWorkerCommand, path, identity, transferio.WriteWorkerCleanup)
	cmd.SysProcAttr = attr
	cmd.Env = []string{}
	status := &stderrCap{cap: stderrCapSize}
	cmd.Stderr = status
	if err := cmd.Run(); err != nil {
		log.Warn().Err(err).Str("detail", strings.TrimSpace(status.buf.String())).Msg("Failed to clean up canceled file publication")
	}
}

// removeCreatedDirsAsRequester walks from parentDir up to createdRoot, running a
// non-recursive rmdir for each directory with the requester's credentials. It can
// therefore remove only empty directories the requester could remove itself; if
// the path changes underneath it, that bound still holds, not the exact directory.
// createdRoot must be parentDir or an ancestor of it.
// Cleanup survives cancellation, skips absent directories, and stops on other failures.
func removeCreatedDirsAsRequester(ctx context.Context, parentDir, createdRoot string, sysProcAttr *syscall.SysProcAttr) {
	if createdRoot == "" || !filepath.IsAbs(parentDir) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	env, err := fileHelperEnvironment(sysProcAttr)
	if err != nil {
		log.Warn().Err(err).Str("path", parentDir).Msg("Skipped cleanup after failed write: cannot resolve the requester's environment")
		return
	}
	for dir := parentDir; ; dir = filepath.Dir(dir) {
		cmd := fileHelperCommand(ctx, "/bin/rmdir", "--", dir)
		cmd.SysProcAttr = sysProcAttr
		cmd.Env = env
		if output, err := cmd.CombinedOutput(); err != nil {
			if ctx.Err() != nil {
				log.Warn().Err(ctx.Err()).Msg("Directory cleanup timed out")
				return
			}
			// Check as the requester without depending on localized rmdir messages.
			// Include -L so a dangling symlink is not treated as an absent directory.
			check := fileHelperCommand(ctx, "/bin/sh", "-c", `! test -e "$1" && ! test -L "$1" || exit 1
parent=${1%/*}
while test -n "$parent"; do
  if test -e "$parent" || test -L "$parent"; then
    test -d "$parent" && test -x "$parent" || exit 1
  fi
  parent=${parent%/*}
done`, "sh", dir)
			check.SysProcAttr = sysProcAttr
			check.Env = env
			if check.Run() != nil {
				if ctx.Err() != nil {
					log.Warn().Err(ctx.Err()).Msg("Directory cleanup timed out")
					return
				}
				log.Warn().Err(err).Str("path", dir).Str("output", strings.TrimSpace(string(output))).Msg("Failed to remove directory after failed write")
				return
			}
		}
		if dir == createdRoot {
			return
		}
	}
}

// writeFileAs streams src to a file under the requested credentials. Caller owns src.
// path must already be absolute: callers sanitize it via utils.SanitizePath, which rejects
// null bytes, UNC/device prefixes, and literal ".." after cleaning.
func writeFileAs(ctx context.Context, path string, src io.Reader, sysProcAttr *syscall.SysProcAttr, allowOverwrite bool) error {
	return writeSizedFileAs(ctx, path, src, sysProcAttr, allowOverwrite, 0)
}

// writeSizedFileAs is writeFileAs for a src of a known size that ends without
// an error only when its content is right. It checks the free space before it
// reads src and leaves an existing file alone until src has ended well, unless
// the requester cannot create a file beside it. A size of zero makes neither
// promise.
func writeSizedFileAs(ctx context.Context, path string, src io.Reader, sysProcAttr *syscall.SysProcAttr, allowOverwrite bool, size int64) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("invalid argument: path must be absolute: %s", path)
	}
	// No-op for the absolute path SanitizePath produces; it is the sanitizer shape CodeQL recognizes.
	path = filepath.Clean("/" + path)
	if err := ctx.Err(); err != nil {
		return err
	}
	if sysProcAttr == nil {
		status := &stderrCap{cap: stderrCapSize}
		err := transferio.WriteFile(ctx, path, temporaryWriteName(filepath.Base(path)), allowOverwrite, size, src, transferProgress(ctx), status)
		if msg := strings.TrimSpace(status.buf.String()); msg != "" {
			log.Warn().Str("detail", msg).Msg("File publication reported a warning")
		}
		return err
	}
	return writeFileAsRequester(ctx, path, src, sysProcAttr, allowOverwrite, size)
}

func writeFileAsRequester(ctx context.Context, path string, src io.Reader, attr *syscall.SysProcAttr, overwrite bool, size int64) error {
	parent := filepath.Dir(path)
	createdRoot := firstMissingAncestor(parent)
	executable, err := utils.SelfExecPath()
	if err != nil {
		return fmt.Errorf("failed to locate the alpamon binary: %w", err)
	}
	temporary := temporaryWriteName(filepath.Base(path))
	reader, commit, err := os.Pipe()
	if err != nil {
		return err
	}
	defer func() { _ = reader.Close() }()
	defer func() { _ = commit.Close() }()

	args := []string{transferio.WriteWorkerCommand, path, temporary, strconv.FormatBool(overwrite)}
	if size > 0 {
		args = append(args, strconv.FormatInt(size, 10))
	}
	// Only a sized write can replace a file, and its worker's context ends with
	// ctx until it starts to.
	workerCtx, cancelWorker, detach := ctx, func() {}, func() bool { return true }
	if size > 0 {
		workerCtx, cancelWorker = context.WithCancel(context.WithoutCancel(ctx))
		defer cancelWorker()
		detach = context.AfterFunc(ctx, cancelWorker)
		defer detach()
	}
	cmd := fileHelperCommand(workerCtx, executable, args...)
	cmd.SysProcAttr = attr
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{reader}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer func() { _ = stdin.Close() }()
	ready, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	defer func() { _ = ready.Close() }()
	stderr := &stderrCap{cap: stderrCapSize}
	cmd.Stderr = stderr
	const cancelGrace = time.Second
	cmd.Cancel = func() error {
		_ = commit.Close()
		_ = stdin.Close()
		if pipe, ok := ready.(*os.File); ok {
			_ = pipe.SetReadDeadline(time.Now().Add(cancelGrace))
		}
		return nil
	}
	cmd.WaitDelay = cancelGrace
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = reader.Close()

	var token [1]byte
	_, readyErr := io.ReadFull(ready, token[:])
	staged := readyErr == nil && token[0] == transferio.WriteWorkerStaged
	replacing := readyErr == nil && token[0] == transferio.WriteWorkerReplacing
	prepared := staged || replacing || readyErr == nil && token[0] == transferio.WriteWorkerInPlace
	source := &errCapReader{r: src}
	var copyErr error
	if prepared {
		// Pipe writes track progress to within one pipe buffer.
		copyErr = copyTransfer(ctx, stdin, source)
	}
	_ = stdin.Close()
	committed := false
	progress := transferProgress(ctx)
	// Stopping the worker while it replaces the file would leave neither the
	// old content nor the new, so past the commit byte only a stalled one ends.
	if copyErr == nil && (staged && ctx.Err() == nil || replacing && detach()) {
		if replacing {
			replaceCtx, stop := newIdleWatchdog(workerCtx, fileIdleTimeout)
			defer stop()
			defer context.AfterFunc(replaceCtx, cancelWorker)()
			transfer, replace := progress, transferProgress(replaceCtx)
			progress = func(n int) {
				replace(n)
				if transfer != nil {
					transfer(n)
				}
			}
		}
		_, copyErr = commit.Write(token[:])
		committed = copyErr == nil
	}
	if !committed {
		_ = commit.Close()
	}
	// A copy-based publication can still make progress after the body closes.
	_, _ = io.Copy(io.Discard, transferio.Reader(context.Background(), ready, progress))
	_ = ready.Close()
	runErr := cmd.Wait()

	identity, msg := transferio.WriteWorkerStatus(stderr.buf.String())
	msg = strings.TrimSpace(msg)
	if runErr == nil && msg != "" {
		log.Warn().Str("detail", msg).Msg("File write worker reported a warning")
	}
	if runErr == nil && prepared && copyErr == nil && (ctx.Err() == nil || replacing && committed) {
		return nil
	}
	signaled := cmd.ProcessState != nil && cmd.ProcessState.Sys().(syscall.WaitStatus).Signaled()
	if replacing && committed && signaled {
		runErr = fmt.Errorf(transferio.DamageWarning+": %w", runErr)
	}
	// A normal exit runs worker cleanup. After a signal, also try removing
	// the acknowledged temporary name under the requester's credentials.
	if staged && signaled {
		if identity != "" {
			recoverCopyAsRequester(ctx, executable, path, identity, attr)
		}
		removeTemporaryAsRequester(ctx, filepath.Join(parent, temporary), attr)
	}
	removeCreatedDirsAsRequester(ctx, parent, createdRoot, attr)
	var exit *exec.ExitError
	if errors.As(runErr, &exit) {
		switch exit.ExitCode() {
		case transferio.WriteWorkerExistsExitCode:
			return os.ErrExist
		case transferio.WriteWorkerDeniedExitCode:
			runErr = os.ErrPermission
		}
	}
	if msg != "" && runErr != nil {
		runErr = fmt.Errorf("%w: %s", runErr, msg)
	}
	if !prepared && runErr == nil {
		runErr = fmt.Errorf("file write worker did not report a destination")
	}
	if source.err != nil && source.err != copyErr {
		copyErr = errors.Join(copyErr, source.err)
	}
	return errors.Join(ctx.Err(), copyErr, runErr)
}

// fileHelperEnvironment resolves helper commands by name only in system directories.
func fileHelperEnvironment(attr *syscall.SysProcAttr) ([]string, error) {
	env, err := utils.ProcessChildEnvironment(attr)
	for i, entry := range env {
		if strings.HasPrefix(entry, "PATH=") {
			env[i] = "PATH=/usr/bin:/bin:/usr/sbin:/sbin"
		}
	}
	return env, err
}

func fileExistsAs(ctx context.Context, path string, attr *syscall.SysProcAttr) (bool, error) {
	if attr == nil {
		return utils.FileExists(path), nil
	}
	return fileTestAs(ctx, path, attr, `test -e "$1" || test -L "$1"`)
}

func fileIsDirAs(ctx context.Context, path string, attr *syscall.SysProcAttr) (bool, error) {
	if attr == nil {
		info, err := os.Stat(path)
		return err == nil && info.IsDir(), err
	}
	dir, err := fileTestAs(ctx, path, attr, `test -e "$1" || exit 2; test -d "$1"`)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 2 {
		return false, fmt.Errorf("source path is missing or inaccessible: %s", path)
	}
	return dir, err
}

func fileTestAs(ctx context.Context, path string, attr *syscall.SysProcAttr, script string) (bool, error) {
	cmd := fileHelperCommand(ctx, "/bin/sh", "-c", script, "sh", path)
	cmd.SysProcAttr = attr
	env, err := fileHelperEnvironment(attr)
	if err != nil {
		return false, err
	}
	cmd.Env = env
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return false, nil
	}
	return err == nil, err
}

func validateTransferDestination(path string, attr *syscall.SysProcAttr) error {
	uid := uint32(os.Geteuid())
	if attr != nil && attr.Credential != nil {
		uid = attr.Credential.Uid
	}
	if uid != 0 {
		return nil
	}
	return validateRootTransferPath(path)
}

func validateRootTransferPath(path string) error {
	pending := strings.Split(strings.TrimPrefix(path, "/"), "/")
	current := "/"
	sticky := []bool{false}
	links := 0
	followsFinalLink := false
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if current != "/" {
				current = filepath.Dir(current)
				sticky = sticky[:len(sticky)-1]
			}
			continue
		}

		next := filepath.Join(current, part)
		onProcfs, err := rootTransferOnProcfs(next)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot verify root transfer destination filesystem %s: %w", next, err)
		}
		if onProcfs {
			return fmt.Errorf("root transfer destination cannot use procfs: %s", next)
		}
		stickyParent := sticky[len(sticky)-1]
		final := len(pending) == 0
		info, err := os.Lstat(next)
		// Only a direct destination in a sticky directory gets an exclusive create.
		if errors.Is(err, os.ErrNotExist) && (!stickyParent || final && !followsFinalLink) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("cannot verify root transfer destination %s: %w", next, err)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			if info.IsDir() {
				return fmt.Errorf("root transfer requires a root-owned directory: %s; run the transfer as the directory's owner", next)
			}
			return fmt.Errorf("root transfer requires a root-owned destination: %s", next)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if stickyParent {
				return fmt.Errorf("root transfer requires a symbolic link in a directory writable only by root: %s", next)
			}
			links++
			if links > 40 {
				return fmt.Errorf("too many symbolic links in root transfer destination: %s", path)
			}
			followsFinalLink = followsFinalLink || final
			target, err := os.Readlink(next)
			if err != nil {
				return fmt.Errorf("cannot read symbolic link %s: %w", next, err)
			}
			if filepath.IsAbs(target) {
				current = "/"
				sticky = sticky[:1]
			}
			// Resolve components in order. Cleaning a link target first could skip
			// directories or links the kernel traverses before processing "..".
			pending = append(strings.Split(target, "/"), pending...)
			continue
		}
		if final && stickyParent && followsFinalLink && !info.Mode().IsRegular() {
			return fmt.Errorf("root transfer requires a regular file in a shared sticky directory: %s", next)
		}
		if final && info.Mode().IsRegular() && st.Nlink != 1 {
			return fmt.Errorf("root transfer requires a file with one link: %s", next)
		}
		writable := info.Mode().Perm()&0022 != 0
		stickyDir := info.IsDir() && info.Mode()&os.ModeSticky != 0 && writable
		if writable && !stickyDir {
			return fmt.Errorf("root transfer requires a destination writable only by root: %s", next)
		}
		if !final && !info.IsDir() {
			return fmt.Errorf("root transfer destination component is not a directory: %s", next)
		}
		current = next
		sticky = append(sticky, stickyDir)
	}
	return nil
}
