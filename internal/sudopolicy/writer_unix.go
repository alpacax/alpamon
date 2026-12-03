//go:build !windows

package sudopolicy

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The directory lock also covers package removal. Replacing or unlinking the
// writer file retires the previous daemon, including fetches still in flight.
const writerName = "local-sudo-writer"

func locked(path string, fn func() error) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	for {
		err = unix.Flock(int(d.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return err
	}
	return fn()
}

func OpenWriter(path, workspace, credential, retryPath string) (write func(bool, int) error, blocked bool, err error) {
	err = locked(path, func() error {
		state, loadErr := Load(path, workspace)
		blocked = state
		lease := filepath.Join(filepath.Dir(path), writerName)
		generation := rand.Text()
		// A new daemon supersedes any earlier pending retry.
		if err := removeIfPresent(retryPath); err != nil {
			return errors.Join(loadErr, err)
		}
		initErr := os.WriteFile(lease, []byte(generation), 0600)
		pending := initErr != nil
		var registration os.FileInfo
		if pending {
			var statErr error
			registration, statErr = os.Stat(credential)
			if statErr != nil {
				return errors.Join(loadErr, initErr, statErr)
			}
			// Keep retry authority on the runtime filesystem if the data disk rejects the lease.
			if err := os.MkdirAll(filepath.Dir(retryPath), 0750); err != nil {
				return errors.Join(loadErr, initErr, err)
			}
			if err := os.WriteFile(retryPath, []byte(generation), 0600); err != nil {
				return errors.Join(loadErr, initErr, err)
			}
		}
		write = func(value bool, owner int) error {
			return locked(path, func() error {
				active := lease
				if pending {
					active = retryPath
				}
				current, err := os.ReadFile(active)
				if errors.Is(err, os.ErrNotExist) {
					return nil
				}
				if err != nil {
					return err
				}
				if string(current) != generation {
					return nil
				}
				if pending {
					info, err := os.Stat(credential)
					if errors.Is(err, os.ErrNotExist) {
						return nil
					}
					if err != nil {
						return err
					}
					if !info.Mode().IsRegular() || info.Size() == 0 || !os.SameFile(registration, info) || registration.ModTime() != info.ModTime() {
						return nil
					}
					if err := os.WriteFile(lease, []byte(generation), 0600); err != nil {
						return err
					}
					if err := removeIfPresent(retryPath); err != nil {
						return err
					}
					pending = false
				}
				if value {
					return Store(path, workspace, owner)
				}
				return Clear(path)
			})
		}
		return errors.Join(loadErr, initErr)
	})
	return
}

func removeIfPresent(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func Revoke(path, retryPath string) error {
	err := locked(path, func() error {
		if err := os.Remove(filepath.Join(filepath.Dir(path), writerName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := Clear(path); err != nil {
			return err
		}
		return removeIfPresent(retryPath)
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
