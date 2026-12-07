//go:build !windows

package transferio

import (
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
	WriteWorkerReady          = '1'
)

var errDestinationExists = errors.New("destination already exists")

// RunWriteWorker receives file contents on src and waits for the parent's
// commit byte before publishing the complete file. Call it in a dedicated process.
func RunWriteWorker(path, temporary string, overwrite bool, src, commit io.Reader, ready, status io.Writer) int {
	err := writeAndPublish(path, temporary, overwrite, src, commit, ready)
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

func writeAndPublish(path, temporary string, overwrite bool, src, commit io.Reader, ready io.Writer) (err error) {
	parent, name := filepath.Dir(path), filepath.Base(path)
	if !filepath.IsAbs(path) || temporary == "" || temporary == "." || temporary == ".." ||
		temporary == name || filepath.Base(temporary) != temporary {
		return fmt.Errorf("invalid file write path")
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
	sharedRoot := os.Geteuid() == 0 && parentInfo.Mode&unix.S_ISVTX != 0 && parentInfo.Mode&0022 != 0
	if sharedRoot && parentInfo.Uid != 0 {
		return fmt.Errorf("root transfer requires a root-owned directory: %s", parent)
	}

	mask := unix.Umask(0)
	unix.Umask(mask)
	requested := os.FileMode(0666)
	if sharedRoot {
		requested = 0644
	}
	mode, err := CreationMode(dir, requested, requested&^os.FileMode(mask))
	if err != nil {
		return fmt.Errorf("failed to determine file mode: %w", err)
	}
	fd, err := unix.Openat(dir, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0600)
	if err != nil {
		return &os.PathError{Op: "create", Path: filepath.Join(parent, temporary), Err: err}
	}
	cleanup := true
	defer func() {
		if !cleanup {
			return
		}
		if removeErr := unix.Unlinkat(dir, temporary, 0); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.Join(err, &os.PathError{Op: "unlink", Path: filepath.Join(parent, temporary), Err: removeErr})
		}
	}()
	file := os.NewFile(uintptr(fd), filepath.Join(parent, temporary))
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", file.Name())
	}
	if err := checkStagingACL(file); err != nil {
		return fmt.Errorf("check temporary file access: %w", err)
	}
	if _, err := ready.Write([]byte{WriteWorkerReady}); err != nil {
		return err
	}

	if _, err := io.Copy(file, src); err != nil {
		return err
	}
	var token [1]byte
	if _, err := io.ReadFull(commit, token[:]); err != nil || token[0] != WriteWorkerReady {
		return errors.New("file write canceled before publication")
	}

	var existing *os.File
	if overwrite {
		var existingInfo os.FileInfo
		existing, existingInfo, err = openDestination(dir, name, path, sharedRoot)
		if err != nil {
			return err
		}
		if existing != nil {
			defer func() { _ = existing.Close() }()
			mode = existingInfo.Mode().Perm()
			// Group mode bits and ACLs are relative to the file's owning group.
			oldGroup := existingInfo.Sys().(*syscall.Stat_t).Gid
			if oldGroup != info.Sys().(*syscall.Stat_t).Gid {
				if err := file.Chown(-1, int(oldGroup)); err != nil {
					return fmt.Errorf("preserve destination group: %w", err)
				}
			}
		}
	}
	var current unix.Stat_t
	if err := unix.Fstatat(dir, temporary, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &os.PathError{Op: "stat", Path: file.Name(), Err: err}
	}
	original := info.Sys().(*syscall.Stat_t)
	if uint64(original.Dev) != uint64(current.Dev) || original.Ino != current.Ino {
		return fmt.Errorf("temporary file changed before publication: %s", file.Name())
	}
	if existing != nil {
		if err := copyDestinationACL(file, existing); err != nil {
			return fmt.Errorf("preserve destination ACL: %w", err)
		}
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	// An absent entry in a shared sticky directory must stay exclusive.
	if overwrite && (!sharedRoot || existing != nil) {
		if err := unix.Renameat(dir, temporary, dir, name); err != nil {
			return &os.PathError{Op: "rename", Path: path, Err: err}
		}
		cleanup = false
		return nil
	}
	if err := unix.Linkat(dir, temporary, dir, name, 0); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errDestinationExists
		}
		return &os.PathError{Op: "link", Path: path, Err: err}
	}
	return nil
}

// Opening for write retains the permission check of an in-place overwrite.
func openDestination(dir int, name, path string, sharedRoot bool) (*os.File, os.FileInfo, error) {
	flags := unix.O_WRONLY | unix.O_NONBLOCK | unix.O_CLOEXEC
	if sharedRoot {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := unix.Openat(dir, name, flags, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	existing := os.NewFile(uintptr(fd), path)
	info, err := existing.Stat()
	if err != nil {
		_ = existing.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = existing.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	if sharedRoot {
		stat := info.Sys().(*syscall.Stat_t)
		if stat.Uid != 0 || stat.Nlink != 1 || info.Mode().Perm()&0022 != 0 {
			_ = existing.Close()
			return nil, nil, fmt.Errorf("root transfer requires a root-owned destination with one link: %s", path)
		}
	}
	return existing, info, nil
}
