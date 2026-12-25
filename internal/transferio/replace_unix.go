//go:build !windows

package transferio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// replace gives an existing file the content of src, which it first receives
// in full beside it. The file keeps its inode, and with it its owner, mode and
// links, and is untouched when src fails or the write is canceled.
//
// Someone who may write the file but not create one next to it still gets it
// written in place, without that protection.
func (w fileWrite) replace(path, temporary string, requested os.FileMode) error {
	// Prove the right to write the file before receiving anything. O_NONBLOCK
	// keeps a FIFO from blocking the open.
	file, _, err := openExisting(path, os.O_WRONLY|os.O_CREATE|unix.O_NONBLOCK, requested)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}

	parent := filepath.Dir(path)
	staged, err := createUnlinked(parent, temporary)
	if errors.Is(err, os.ErrPermission) || errors.Is(err, unix.EROFS) {
		if err := checkReplaceSpace(file, w.size); err != nil {
			return err
		}
		if err := file.Truncate(0); err != nil {
			return err
		}
		return errors.Join(w.writeExisting(file), w.ctx.Err(), file.Close())
	}
	if err != nil {
		return err
	}
	defer func() { _ = staged.Close() }()
	if err := checkStagedReplaceSpace(file, staged, w.size); err != nil {
		return err
	}
	if _, err := w.ready.Write([]byte{WriteWorkerReplacing}); err != nil {
		return err
	}
	written, err := w.copy(staged)
	if err != nil {
		return err
	}
	if err := w.awaitCommit(WriteWorkerReplacing); err != nil {
		return err
	}
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if err := checkReplaceSpace(file, written); err != nil {
		return err
	}
	return w.replaceContent(file, staged, written)
}

// replaceContent runs to the end once started: from its first write on, the
// old content is gone and stopping would leave neither file.
func (w fileWrite) replaceContent(file, staged *os.File, size int64) error {
	progress := w.progress
	if w.commit != nil {
		// The parent may die and close the pipe that takes the heartbeats.
		signal.Ignore(syscall.SIGPIPE)
		progress = workerProgress(w.ready)
	}
	if _, err := staged.Seek(0, io.SeekStart); err != nil {
		return err
	}
	n, err := io.Copy(Writer(context.Background(), file, progress), staged)
	if err == nil && n != size {
		err = fmt.Errorf("copied %d of %d received bytes: %w", n, size, io.ErrUnexpectedEOF)
	}
	if err == nil {
		err = file.Truncate(size)
	}
	if err == nil {
		// Not every filesystem can sync.
		if err = SyncWithProgress(file.Sync, progress); operationUnsupported(err) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
			err = nil
		}
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return fmt.Errorf("the existing file may be damaged: %w", err)
	}
	return nil
}

// createUnlinked creates a file only its descriptor can reach, so nothing is
// left behind however the process ends.
func createUnlinked(parent, name string) (*os.File, error) {
	dir, err := OpenDirectoryForLookup(parent, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: parent, Err: err}
	}
	defer func() { _ = unix.Close(dir) }()
	path := filepath.Join(parent, name)
	fd, err := unix.Openat(dir, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	file := os.NewFile(uintptr(fd), path)
	if err := unlinkName(dir, name, path); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

// awaitCommit blocks until the parent confirms that src was complete.
func (w fileWrite) awaitCommit(want byte) error {
	if w.commit == nil {
		return nil
	}
	var token [1]byte
	if _, err := io.ReadFull(w.commit, token[:]); err != nil || token[0] != want {
		return errors.New("file write canceled before publication")
	}
	return nil
}

// checkStagedReplaceSpace fails unless size bytes fit in staged and, while they
// are still there, in file as well.
func checkStagedReplaceSpace(file, staged *os.File, size int64) error {
	var from, to unix.Stat_t
	if err := errors.Join(unix.Fstat(int(staged.Fd()), &from), unix.Fstat(int(file.Fd()), &to)); err != nil {
		return err
	}
	needed := size
	if from.Dev == to.Dev {
		needed += max(0, size-int64(to.Blocks)*512)
	} else if err := checkReplaceSpace(file, size); err != nil {
		return err
	}
	return CheckSpace(filepath.Dir(staged.Name()), needed)
}

// checkReplaceSpace fails unless the file's volume can hold size bytes in it,
// counting the blocks the file already has.
func checkReplaceSpace(file *os.File, size int64) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	allocated := info.Sys().(*syscall.Stat_t).Blocks * 512
	var volume unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &volume); err != nil {
		return fmt.Errorf("check free space for %s: %w", file.Name(), err)
	}
	return compareSpace(filepath.Dir(file.Name()), size-allocated, statfsAvailable(volume))
}

func statfsAvailable(volume unix.Statfs_t) uint64 {
	return uint64(volume.Bavail) * uint64(volume.Bsize)
}

// AvailableSpace returns the bytes the caller can still write to dir's volume.
func AvailableSpace(dir string) (uint64, error) {
	var volume unix.Statfs_t
	if err := unix.Statfs(dir, &volume); err != nil {
		return 0, err
	}
	return statfsAvailable(volume), nil
}
