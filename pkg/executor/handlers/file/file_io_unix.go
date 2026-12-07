//go:build !windows

package file

import (
	"bytes"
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

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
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
	env, err := fileHelperEnvironment(sysProcAttr)
	if err != nil {
		return nil, 0, err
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
		return nil, 0, fmt.Errorf("failed to stat source file: %w", err)
	}
	size, err := strconv.ParseInt(strings.TrimSpace(string(output)), 10, 64)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to parse source file size: %w", err)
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

func fileIdentityStatFlag() string {
	if runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" {
		return "-f"
	}
	return "-c"
}

// removeAsRequester checks the recorded identity and removes the matching
// destination under the requester's credentials, even after cancellation.
func removeAsRequester(ctx context.Context, path, identity string, sysProcAttr *syscall.SysProcAttr) {
	if identity == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	cmd := fileHelperCommand(ctx, "/bin/sh", "-c", `cd "$1" || exit 0
current=$(stat "$4" '%d:%i' -- "./$2") || exit 0
test "$current" = "$3" || exit 0
exec rm -f -- "./$2"`, "sh", filepath.Dir(path), filepath.Base(path), identity, fileIdentityStatFlag())
	cmd.SysProcAttr = sysProcAttr
	env, err := fileHelperEnvironment(sysProcAttr)
	if err != nil {
		return
	}
	cmd.Env = env
	_ = cmd.Run()
	if ctx.Err() != nil {
		log.Warn().Err(ctx.Err()).Msg("File removal timed out")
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
	if !filepath.IsAbs(path) {
		return fmt.Errorf("invalid argument: path must be absolute: %s", path)
	}
	// No-op for the absolute path SanitizePath produces; it is the sanitizer shape CodeQL recognizes.
	path = filepath.Clean("/" + path)
	if os.Geteuid() == 0 && (sysProcAttr == nil || sysProcAttr.Credential == nil || sysProcAttr.Credential.Uid == 0) {
		parent, err := os.Stat(filepath.Dir(path))
		if err == nil && parent.Mode()&os.ModeSticky != 0 && parent.Mode().Perm()&0022 != 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
			if err == nil {
				writeErr := copyTransfer(ctx, f, src)
				closeErr := f.Close()
				if err := errors.Join(writeErr, closeErr); err != nil {
					_ = os.Remove(path)
					return err
				}
				return nil
			}
			if !allowOverwrite || !errors.Is(err, os.ErrExist) {
				return err
			}
			// A root-owned regular entry cannot be replaced by another account in this parent.
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
				return fmt.Errorf("root transfer requires a root-owned regular file: %s", path)
			}
			if info.Sys().(*syscall.Stat_t).Nlink != 1 {
				return fmt.Errorf("root transfer requires a file with one link: %s", path)
			}
		}
	}
	if sysProcAttr == nil {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := os.OpenFile(path, transferOpenFlags(allowOverwrite), 0644)
		if err != nil {
			return err
		}
		err = copyTransfer(ctx, f, src)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path) // drop partial write so retry isn't blocked by AllowOverwrite=false
		}
		return err
	}
	parentDir := filepath.Dir(path)
	createdRoot := firstMissingAncestor(parentDir)
	_, targetStatErr := os.Lstat(path)
	createdTarget := os.IsNotExist(targetStatErr)
	script := fmt.Sprintf("mkdir -p %s && tee %s > /dev/null", utils.Quote(parentDir), utils.Quote(path))
	var identity bytes.Buffer
	if createdTarget {
		// Record the identity of the open file, even if its name has moved.
		script = fmt.Sprintf(`mkdir -p %s || exit
set -C
exec 3>%s
test -f /dev/fd/3 || exit 1
stat -L %s '%%d:%%i' -- /dev/fd/3 || exit
tee >&3`, utils.Quote(parentDir), utils.Quote(path), fileIdentityStatFlag())
	}
	// Create parents as the requesting user to preserve filesystem permissions.
	cmd := fileHelperCommand(context.WithoutCancel(ctx), "/bin/sh", "-c", script)
	attr := *sysProcAttr
	attr.Setpgid = !attr.Setsid
	attr.Pgid = 0
	cmd.SysProcAttr = &attr
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.Stdout = &identity
	env, err := fileHelperEnvironment(sysProcAttr)
	if err != nil {
		return err
	}
	cmd.Env = env
	// Preserve source errors even if the pipe write or the helper also fails.
	progress := transferProgress(ctx)
	erc := &errCapReader{r: src}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer func() { _ = stdin.Close() }()
	errW := &stderrCap{cap: stderrCapSize}
	cmd.Stderr = errW
	// A canceled shell can leave a helper holding stderr until it exits.
	cmd.WaitDelay = time.Second
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	canceled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(canceled)
		_ = cmd.Cancel()
		_ = stdin.Close()
	})
	// Pipe writes can complete only as tee drains the buffer, so writes
	// to stdin track disk progress to within one pipe buffer.
	_, writeErr := io.Copy(transferio.Writer(ctx, stdin, progress), transferio.Reader(ctx, erc, progress))
	_ = stdin.Close()
	// Join the cancellation callback before reaping the process group leader.
	exitErr := commandcancel.WaitExited(cmd.Process.Pid)
	if !stop() {
		<-canceled
	} else if exitErr != nil || ctx.Err() != nil {
		_ = cmd.Cancel()
	}
	runErr := cmd.Wait()
	if runErr == nil {
		runErr = errors.Join(writeErr, exitErr)
	}

	if runErr != nil {
		// A canceled copy can stop in a pipe write or between reads without a source error.
		// Only clean up a new destination, under the requester's permissions.
		if createdTarget {
			removeAsRequester(ctx, path, strings.TrimSpace(identity.String()), sysProcAttr)
		}
		removeCreatedDirsAsRequester(ctx, parentDir, createdRoot, sysProcAttr)
		var details []string
		if msg := strings.TrimSpace(errW.buf.String()); msg != "" {
			details = append(details, msg)
		}
		if erc.err != nil && erc.err != runErr {
			details = append(details, erc.err.Error())
		}
		if len(details) > 0 {
			return fmt.Errorf("%w: %s", runErr, strings.Join(details, "; "))
		}
		return runErr
	}
	if erc.err != nil {
		return fmt.Errorf("failed to read source: %w", erc.err)
	}
	return nil
}

// fileHelperEnvironment pins PATH to the system directories, so the mkdir, tee and rm
// that file helper scripts call by name resolve only there.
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
