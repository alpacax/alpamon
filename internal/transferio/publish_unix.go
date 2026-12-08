//go:build !windows

package transferio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	WriteWorkerCommand        = "file-write"
	WriteWorkerExistsExitCode = 2
	WriteWorkerDeniedExitCode = 3
	WriteWorkerStaged         = '1'
	WriteWorkerInPlace        = '2'
)

var errDestinationExists = fmt.Errorf("destination already exists: %w", os.ErrExist)

type publishOperations struct {
	rename func(int, string, string) error
	link   func(int, string, int, string, int) error
}

var systemPublish = publishOperations{rename: renameNoReplace, link: unix.Linkat}

type fileWrite struct {
	ctx           context.Context
	src, commit   io.Reader
	ready, status io.Writer
	progress      func(int)
}

// WriteFile writes in the caller's process when no credential change is needed.
func WriteFile(ctx context.Context, path, temporary string, overwrite bool, src io.Reader, progress func(int), status io.Writer) error {
	write := fileWrite{ctx: ctx, src: src, ready: io.Discard, status: status, progress: progress}
	return write.destination(path, temporary, overwrite, 0644)
}

// RunWriteWorker receives file contents on src. For a new file it waits for
// the parent's commit byte before publishing. Call it in a dedicated process.
func RunWriteWorker(path, temporary string, overwrite bool, src, commit io.Reader, ready, status io.Writer) int {
	write := fileWrite{ctx: context.Background(), src: src, commit: commit, ready: ready, status: status}
	err := write.destination(path, temporary, overwrite, 0666)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errDestinationExists):
		return WriteWorkerExistsExitCode
	case errors.Is(err, os.ErrPermission):
		_, _ = fmt.Fprintln(status, err)
		return WriteWorkerDeniedExitCode
	default:
		_, _ = fmt.Fprintln(status, err)
		return 1
	}
}

func (w fileWrite) destination(path, temporary string, overwrite bool, requested os.FileMode) error {
	parent, name := filepath.Dir(path), filepath.Base(path)
	if !filepath.IsAbs(path) || temporary == "" || temporary == "." || temporary == ".." ||
		temporary == name || filepath.Base(temporary) != temporary {
		return errors.New("invalid file write path")
	}
	info, err := os.Lstat(path)
	if err == nil {
		if !overwrite {
			return errDestinationExists
		}
		return w.overwrite(path, info, requested)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	// Pin the directory so creation, publication and cleanup use the same parent.
	dir, err := OpenDirectoryForLookup(parent, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: parent, Err: err}
	}
	defer func() { _ = unix.Close(dir) }()
	var parentInfo unix.Stat_t
	if err := unix.Fstat(dir, &parentInfo); err != nil {
		return &os.PathError{Op: "stat", Path: parent, Err: err}
	}
	if os.Geteuid() == 0 && parentInfo.Mode&unix.S_ISVTX != 0 && parentInfo.Mode&0022 != 0 {
		if parentInfo.Uid != 0 {
			return fmt.Errorf("root transfer requires a root-owned directory: %s", parent)
		}
		requested = 0644
	}
	return w.stage(dir, path, name, temporary, requested, systemPublish)
}

func (w fileWrite) overwrite(path string, info os.FileInfo, requested os.FileMode) error {
	flags := os.O_WRONLY | os.O_TRUNC
	link := info.Mode()&os.ModeSymlink != 0
	var sharedRoot bool
	if os.Geteuid() == 0 {
		parent, err := os.Stat(filepath.Dir(path))
		if err != nil {
			return err
		}
		sharedRoot = parent.Mode()&os.ModeSticky != 0 && parent.Mode().Perm()&0022 != 0
		if sharedRoot {
			if parent.Sys().(*syscall.Stat_t).Uid != 0 {
				return fmt.Errorf("root transfer requires a root-owned directory: %s", filepath.Dir(path))
			}
			// Check the open file before taking any action on it.
			flags = os.O_WRONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK
		}
	}
	file, err := os.OpenFile(path, flags, requested)
	if errors.Is(err, os.ErrNotExist) && link && !sharedRoot {
		// Preserve a dangling final link when creating its referent. An absent
		// link here must not turn into an in-place create at the destination.
		target, linkErr := os.Readlink(path)
		if linkErr != nil {
			return linkErr
		}
		if !filepath.IsAbs(target) {
			target = filepath.Dir(path) + string(os.PathSeparator) + target
		}
		file, err = os.OpenFile(target, flags|os.O_CREATE, requested)
	}
	if err != nil {
		return err
	}
	err = w.writeExisting(file, sharedRoot)
	return errors.Join(w.ctx.Err(), err, file.Close())
}

func (w fileWrite) writeExisting(file *os.File, sharedRoot bool) error {
	if sharedRoot {
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", file.Name())
		}
		stat := info.Sys().(*syscall.Stat_t)
		if stat.Uid != 0 || stat.Nlink != 1 || info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("root transfer requires a root-owned destination with one link: %s", file.Name())
		}
		if err := file.Truncate(0); err != nil {
			return err
		}
	}
	if _, err := w.ready.Write([]byte{WriteWorkerInPlace}); err != nil {
		return err
	}
	_, err := w.copy(file)
	return err
}

func (w fileWrite) stage(dir int, path, name, temporary string, requested os.FileMode, ops publishOperations) (err error) {
	createMode, finalMode := requested, requested
	if w.commit != nil {
		// The dedicated process can query its umask without changing the agent's.
		mask := unix.Umask(0)
		unix.Umask(mask)
		finalMode, err = CreationMode(dir, requested, requested&^os.FileMode(mask))
		if err != nil {
			return fmt.Errorf("failed to determine file mode: %w", err)
		}
		createMode = 0600
	}
	tempPath := filepath.Join(filepath.Dir(path), temporary)
	fd, err := unix.Openat(dir, temporary, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, uint32(createMode))
	if err != nil {
		return &os.PathError{Op: "create", Path: tempPath, Err: err}
	}
	published := false
	defer func() {
		if published {
			return
		}
		if removeErr := unlinkName(dir, temporary, tempPath); removeErr != nil {
			err = errors.Join(err, removeErr)
		}
	}()
	file := os.NewFile(uintptr(fd), tempPath)
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", tempPath)
	}
	if _, err := w.ready.Write([]byte{WriteWorkerStaged}); err != nil {
		return err
	}
	written, err := w.copy(file)
	if err != nil {
		return err
	}
	if w.commit != nil {
		var token [1]byte
		if _, err := io.ReadFull(w.commit, token[:]); err != nil || token[0] != WriteWorkerStaged {
			return errors.New("file write canceled before publication")
		}
		if err := file.Chmod(finalMode); err != nil {
			return err
		}
	}
	if err := w.ctx.Err(); err != nil {
		return err
	}

	var current unix.Stat_t
	if err := unix.Fstatat(dir, temporary, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &os.PathError{Op: "stat", Path: tempPath, Err: err}
	}
	original := info.Sys().(*syscall.Stat_t)
	if uint64(original.Dev) != uint64(current.Dev) || original.Ino != current.Ino {
		return fmt.Errorf("temporary file changed before publication: %s", tempPath)
	}
	// Retain the staged inode for the copy fallback while checking the writer's close.
	readFD, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "dup", Path: tempPath, Err: err}
	}
	staged := os.NewFile(uintptr(readFD), tempPath)
	defer func() { _ = staged.Close() }()
	if err := file.Close(); err != nil {
		return err
	}
	temporaryRemains, err := ops.publish(dir, temporary, name, func() error {
		return w.publishByCopy(dir, name, path, staged, written, requested)
	})
	if errors.Is(err, os.ErrExist) {
		return errDestinationExists
	}
	if err != nil {
		return &os.PathError{Op: "publish", Path: path, Err: err}
	}
	published = true
	if temporaryRemains {
		if err := unlinkName(dir, temporary, tempPath); err != nil {
			_, _ = fmt.Fprintln(w.status, err)
		}
	}
	return nil
}

func (w fileWrite) copy(file *os.File) (int64, error) {
	return io.Copy(Writer(w.ctx, file, w.progress), Reader(w.ctx, w.src, w.progress))
}

func (ops publishOperations) publish(dir int, temporary, name string, copyIntoPlace func() error) (temporaryRemains bool, err error) {
	err = ops.rename(dir, temporary, name)
	if !errors.Is(err, unix.EINVAL) && !operationUnsupported(err) && !errors.Is(err, unix.ENOSYS) {
		return false, err
	}
	err = ops.link(dir, temporary, dir, name, 0)
	if errors.Is(err, unix.EPERM) || operationUnsupported(err) || errors.Is(err, unix.EXDEV) {
		err = copyIntoPlace()
	}
	return err == nil, err
}

func operationUnsupported(err error) bool {
	return errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP)
}

func (w fileWrite) publishByCopy(dir int, name, path string, staged *os.File, size int64, mode os.FileMode) (err error) {
	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	progress := w.progress
	if w.commit != nil {
		progress = workerProgress(w.ready)
		// The parent keeps the commit pipe open until the worker finishes.
		go func() {
			var token [1]byte
			_, _ = io.ReadFull(w.commit, token[:])
			cancel()
		}()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var parent unix.Stat_t
	if w.commit != nil {
		if err := unix.Fstat(dir, &parent); err != nil {
			return &os.PathError{Op: "stat", Path: filepath.Dir(path), Err: err}
		}
	}
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode))
	if err != nil {
		return &os.PathError{Op: "create", Path: path, Err: err}
	}
	destination := os.NewFile(uintptr(fd), path)
	defer func() { _ = destination.Close() }()
	var created unix.Stat_t
	if err := unix.Fstat(fd, &created); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	identity := statIdentity(created)
	defer func() {
		if err != nil {
			err = errors.Join(err, unlinkCreatedDestination(dir, name, path, identity))
		}
	}()
	if w.commit != nil {
		if err := reportCopyIdentity(w.status, statIdentity(parent), identity); err != nil {
			return err
		}
	}
	if _, err := staged.Seek(0, io.SeekStart); err != nil {
		return err
	}
	n, err := io.Copy(Writer(ctx, destination, progress), Reader(ctx, staged, nil))
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("copied %d of %d staged bytes: %w", n, size, io.ErrUnexpectedEOF)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := destination.Sync(); err != nil {
		return err
	}
	matches, err := sameDirectoryEntry(dir, name, identity)
	if err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if !matches {
		return fmt.Errorf("destination changed during publication: %s", path)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := destination.Close(); err != nil {
		return err
	}
	if w.commit != nil {
		_, _ = io.WriteString(w.status, copyPublished)
	}
	return nil
}

func unlinkCreatedDestination(dir int, name, path string, created fileIdentity) error {
	matches, err := sameDirectoryEntry(dir, name, created)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if !matches {
		return nil
	}
	return unlinkName(dir, name, path)
}

func sameDirectoryEntry(dir int, name string, expected fileIdentity) (bool, error) {
	var current unix.Stat_t
	if err := unix.Fstatat(dir, name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false, err
	}
	return current.Mode&unix.S_IFMT == unix.S_IFREG && expected == statIdentity(current), nil
}

func unlinkName(dir int, name, path string) error {
	if err := unix.Unlinkat(dir, name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &os.PathError{Op: "unlink", Path: path, Err: err}
	}
	return nil
}
