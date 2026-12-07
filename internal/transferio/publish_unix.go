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
	return w.stage(dir, path, name, temporary, requested)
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
	return w.copy(file)
}

func (w fileWrite) stage(dir int, path, name, temporary string, requested os.FileMode) (err error) {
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
	fd, err := unix.Openat(dir, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, uint32(createMode))
	if err != nil {
		return &os.PathError{Op: "create", Path: tempPath, Err: err}
	}
	published := false
	defer func() {
		if published {
			return
		}
		if removeErr := unlinkTemporary(dir, temporary, tempPath); removeErr != nil {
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
	if err := w.copy(file); err != nil {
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
	if err := file.Close(); err != nil {
		return err
	}
	linked, err := publishDestination(dir, temporary, name)
	if errors.Is(err, os.ErrExist) {
		return errDestinationExists
	}
	if err != nil {
		return &os.PathError{Op: "publish", Path: path, Err: err}
	}
	published = true
	if linked {
		if err := unlinkTemporary(dir, temporary, tempPath); err != nil {
			_, _ = fmt.Fprintln(w.status, err)
		}
	}
	return nil
}

func (w fileWrite) copy(file *os.File) error {
	_, err := io.Copy(Writer(w.ctx, file, w.progress), Reader(w.ctx, w.src, w.progress))
	return err
}

func publishDestination(dir int, temporary, name string) (linked bool, err error) {
	err = renameNoReplace(dir, temporary, name)
	if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.ENOSYS) {
		return false, err
	}
	err = unix.Linkat(dir, temporary, dir, name, 0)
	return err == nil, err
}

func unlinkTemporary(dir int, temporary, path string) error {
	if err := unix.Unlinkat(dir, temporary, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &os.PathError{Op: "unlink", Path: path, Err: err}
	}
	return nil
}
