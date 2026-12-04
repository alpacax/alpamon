//go:build linux || darwin

package identity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type installationLock struct{ file *os.File }

func (lock *installationLock) Close() error { return lock.file.Close() }

func resolveInstallationPath(path string) (string, error) {
	root := "/"
	if err := checkInstallationAncestor(root); err != nil {
		return "", err
	}
	parts := strings.Split(path, "/")
	mayCreate := true
	for links := 0; len(parts) > 0; {
		part := parts[0]
		parts = parts[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			root = filepath.Dir(root)
			continue
		}
		path := filepath.Join(root, part)
		info, err := os.Lstat(path)
		if mayCreate && len(parts) == 0 && errors.Is(err, os.ErrNotExist) {
			return path, nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			links++
			if links > 40 {
				return "", errors.New("too many installation path links")
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || !trustedUnixOwner(stat.Uid) {
				return "", errors.New("untrusted owner of installation path link")
			}
			target, err := os.Readlink(path)
			if err != nil {
				return "", err
			}
			if filepath.IsAbs(target) {
				root = "/"
			}
			if len(parts) == 0 {
				mayCreate = false
			}
			parts = append(strings.Split(target, "/"), parts...)
			continue
		}
		if len(parts) == 0 {
			return path, nil
		}
		if err := checkInstallationAncestor(path); err != nil {
			return "", err
		}
		root = path
	}
	return root, nil
}

func acquireLock(path string) (*installationLock, error) {
	if err := checkLockAncestors(filepath.Dir(path)); err != nil {
		return nil, err
	}
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	var stat unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &stat); err != nil {
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o022 != 0 {
		return nil, errors.New("unsafe installation directory ownership or permissions")
	}
	if err := checkUnixACL(dir); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(dir.Fd()), lockFilename, unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_CREAT|unix.O_RDWR|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open installation lock: %w", err)
	}
	file := os.NewFile(uintptr(fd), lockFilename)
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o777 != 0o600 || stat.Nlink != 1 {
		return nil, errors.Join(errors.New("unsafe installation lock file"), file.Close())
	}
	if err := checkUnixACL(file); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.Join(ErrAlreadyRunning, file.Close())
		}
		return nil, errors.Join(fmt.Errorf("lock installation: %w", err), file.Close())
	}
	return &installationLock{file: file}, nil
}

func checkLockAncestors(path string) error {
	parent := filepath.Dir(path)
	if parent != path {
		if err := checkLockAncestors(parent); err != nil {
			return err
		}
	}
	return checkInstallationAncestor(path)
}

func checkInstallationAncestor(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || !trustedUnixOwner(stat.Uid) ||
		(info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0) {
		return errors.New("unsafe installation directory ancestor")
	}
	return checkAncestorACL(path)
}

func trustedUnixOwner(uid uint32) bool { return uid == 0 || uid == uint32(os.Geteuid()) }

func checkDatabaseFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Nlink != 1 ||
		stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o022 != 0 {
		return errors.New("unsafe installation database file")
	}
	return checkAncestorACL(path)
}
