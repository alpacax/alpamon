// Package authstate owns the persistent Linux PAM listener marker.
package authstate

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const stateDir = "/var/lib/alpamon"
const marker = "auth-initialized"

// ArmDirectory runs after listen(2). Sync even an existing marker: a previous
// start may have failed between its creation and directory sync.
func ArmDirectory(dir string, owner, group uint32) error {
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

// LockListenerDir serializes listener ownership and cleanup on the directory
// inode. The socket itself is replaced on every bind.
func LockListenerDir(dir string) (func(), error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("lock auth listener directory: %w", err)
	}
	return func() { _ = unix.Close(fd) }, nil
}

// Clear removes the marker last. An uncertain socket identity or connect result
// leaves registration armed so an operator can stop the service and retry.
func Clear() error { return ClearUnder("/") }

// ClearUnder clears the installed auth state under the given filesystem root.
func ClearUnder(root string) error {
	tree, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer func() { _ = tree.Close() }()
	return clear(tree, "var/lib/alpamon", "run/alpamon")
}

// Resolve existing host directories before opening them beneath /. A runtime
// directory may still need to be created after reboot.
func hostDirectory(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		return strings.TrimPrefix(resolved, "/"), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
		return "", err
	}
	parent, err := hostDirectory(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(path)), nil
}

func clear(tree *os.Root, state, runtime string) error {
	if tree.Name() == "/" {
		stateParent, err := hostDirectory(filepath.Join("/", filepath.Dir(state)))
		if err != nil {
			return err
		}
		state = filepath.Join(stateParent, filepath.Base(state))
		runParent, err := hostDirectory(filepath.Join("/", filepath.Dir(runtime)))
		if err != nil {
			return err
		}
		runtime = filepath.Join(runParent, filepath.Base(runtime))
	}
	const dirFlags = unix.O_DIRECTORY | unix.O_RDONLY | unix.O_NOFOLLOW
	runDir, err := tree.OpenFile(runtime, dirFlags, 0)
	if errors.Is(err, os.ErrNotExist) {
		// A reboot can remove the runtime directory while a marker remains.
		if _, statErr := tree.Lstat(filepath.Join(state, marker)); errors.Is(statErr, os.ErrNotExist) {
			return nil
		} else if statErr != nil {
			return statErr
		}
		if err = tree.MkdirAll(runtime, 0750); err != nil {
			return err
		}
		runDir, err = tree.OpenFile(runtime, dirFlags, 0)
	}
	if err != nil {
		return err
	}
	defer func() { _ = runDir.Close() }()
	runFD := int(runDir.Fd())
	if err = unix.Flock(runFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("lock auth listener directory: %w", err)
	}
	stateDir, err := tree.OpenFile(state, dirFlags, 0)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if stateDir != nil {
		defer func() { _ = stateDir.Close() }()
	}
	if err := removeStaleSocket(runFD); err != nil {
		return err
	}
	if stateDir == nil {
		return nil
	}
	fd := int(stateDir.Fd())
	if err = unix.Unlinkat(fd, marker, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return unix.Fsync(fd)
}

// Probe the socket under the same pinned directory used for unlinkat.
func removeStaleSocket(fd int) error {
	const name = "auth.sock"
	var info unix.Stat_t
	err := unix.Fstatat(fd, name, &info, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return errors.New("unexpected object at auth socket path")
	}
	path := fmt.Sprintf("/proc/self/fd/%d/%s", fd, name)
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		_ = conn.Close()
		return errors.New("auth listener still active")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return err
	}
	var current unix.Stat_t
	if err := unix.Fstatat(fd, name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if info.Dev != current.Dev || info.Ino != current.Ino {
		return errors.New("auth socket changed during cleanup")
	}
	return unix.Unlinkat(fd, name, 0)
}
