// Package authstate owns the persistent Linux PAM listener marker.
package authstate

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const stateDir = "/var/lib/alpamon"
const marker = "auth-initialized"

// Arm runs only after listen(2) has succeeded. Sync even an existing marker:
// a previous start may have failed between its creation and directory sync.
func Arm() error { return arm(stateDir, 0, 0) }

func arm(dir string, owner, group uint32) error {
	if err := os.Mkdir(dir, 0750); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	parent, err := os.Open(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	if err = parent.Sync(); err != nil {
		return err
	}
	fd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != owner || st.Mode&0022 != 0 {
		return fmt.Errorf("unsafe auth state directory %s", dir)
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	f, err := unix.Openat(fd, marker, flags|unix.O_CREAT|unix.O_EXCL, 0600)
	if errors.Is(err, unix.EEXIST) {
		f, err = unix.Openat(fd, marker, flags, 0)
	}
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(f) }()
	if err = unix.Fstat(f, &st); err != nil {
		return err
	}
	if st.Mode&(unix.S_IFMT|07777) != unix.S_IFREG|0600 || st.Uid != owner || st.Gid != group || st.Nlink != 1 || st.Size != 0 {
		return fmt.Errorf("invalid auth marker in %s", dir)
	}
	if err = unix.Fsync(f); err != nil {
		return err
	}
	return unix.Fsync(fd)
}

// Present includes a retained socket from an older installation without a marker.
func Present() (bool, error) {
	for _, path := range []string{filepath.Join(stateDir, marker), "/run/alpamon/auth.sock"} {
		_, err := os.Lstat(path)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

// Clear removes the marker last. An uncertain socket identity or connect result
// leaves registration armed so an operator can stop the service and retry.
func Clear() error { return ClearUnder("/") }

// ClearUnder clears the installed auth state under the given filesystem root.
func ClearUnder(root string) error {
	return clear(filepath.Join(root, stateDir), filepath.Join(root, "run/alpamon/auth.sock"))
}
func clear(dir, path string) error {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("unexpected object at %s", path)
		}
		c, dialErr := net.DialTimeout("unix", path, time.Second)
		if dialErr == nil {
			_ = c.Close()
			return fmt.Errorf("auth listener still active at %s", path)
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) {
			return dialErr
		}
		current, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !os.SameFile(info, current) {
			return fmt.Errorf("auth socket changed at %s", path)
		}
		if err = os.Remove(path); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err = unix.Unlinkat(fd, marker, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return unix.Fsync(fd)
}
