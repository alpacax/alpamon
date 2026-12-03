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

func OpenWriter(path, workspace string) (write func(bool, int) error, blocked bool, err error) {
	err = locked(path, func() error {
		state, loadErr := Load(path, workspace)
		blocked = state
		lease := filepath.Join(filepath.Dir(path), writerName)
		generation := rand.Text()
		if err := os.WriteFile(lease, []byte(generation), 0600); err != nil {
			return errors.Join(loadErr, err)
		}
		write = func(value bool, owner int) error {
			return locked(path, func() error {
				current, err := os.ReadFile(lease)
				if errors.Is(err, os.ErrNotExist) {
					return nil
				}
				if err != nil {
					return err
				}
				if string(current) != generation {
					return nil
				}
				if value {
					return Store(path, workspace, owner)
				}
				return Clear(path)
			})
		}
		return loadErr
	})
	return
}

func Revoke(path string) error {
	err := locked(path, func() error {
		if err := os.Remove(filepath.Join(filepath.Dir(path), writerName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return Clear(path)
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
