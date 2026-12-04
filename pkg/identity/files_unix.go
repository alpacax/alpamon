//go:build linux || darwin

package identity

import (
	"errors"
	"os"
	"syscall"
)

func createProtectedDir(path string) error {
	return os.Mkdir(path, 0o700)
}

func createProtectedFile(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

func checkProtected(file *os.File, before os.FileInfo, directory bool) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || !os.SameFile(before, info) {
		return errCorruptStore
	}
	if directory {
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			return errCorruptStore
		}
	} else if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || stat.Nlink != 1 {
		return errCorruptStore
	}
	return checkUnixACL(file)
}

func commitProtectedFile(root *os.Root, tmp, name string) error {
	return root.Rename(tmp, name)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
