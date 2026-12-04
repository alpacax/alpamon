//go:build !windows

package sudopolicy

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The directory lock also covers package removal. Replacing or unlinking the
// writer file retires the previous daemon, including fetches still in flight.
const writerName = "local-sudo-writer"
const fallbackName = "local-sudo-writer-pending"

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
		fallback := filepath.Join(filepath.Dir(path), fallbackName)
		initErr := removeIfPresent(retryPath)
		if initErr == nil {
			initErr = removeIfPresent(fallback)
		}
		if initErr == nil {
			initErr = os.WriteFile(lease, []byte(generation), 0600)
		}
		pending := initErr != nil
		activeRetry := retryPath
		var registration [sha256.Size]byte
		if pending {
			content, readErr := os.ReadFile(credential)
			if readErr != nil {
				return errors.Join(loadErr, initErr, readErr)
			}
			registration = sha256.Sum256(content)
			retryErr := os.MkdirAll(filepath.Dir(retryPath), 0750)
			if retryErr == nil {
				retryErr = os.WriteFile(retryPath, []byte(generation), 0600)
			}
			if retryErr != nil {
				// Keep a revocable retry when the runtime token cannot be written.
				activeRetry = fallback
				if err := os.WriteFile(fallback, []byte(generation), 0600); err != nil {
					return errors.Join(loadErr, initErr, retryErr, err)
				}
			}
		}
		write = func(value bool, owner int) error {
			return locked(path, func() error {
				active := lease
				if pending {
					active = activeRetry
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
					content, err := os.ReadFile(credential)
					if errors.Is(err, os.ErrNotExist) {
						return nil
					}
					if err != nil {
						return err
					}
					if len(content) == 0 || sha256.Sum256(content) != registration {
						return nil
					}
					if activeRetry == fallback {
						if err := removeIfPresent(retryPath); err != nil {
							return err
						}
					}
					if err := os.WriteFile(lease, []byte(generation), 0600); err != nil {
						return err
					}
					if err := removeIfPresent(activeRetry); err != nil {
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
		retryErr := errors.Join(removeIfPresent(retryPath), removeIfPresent(filepath.Join(filepath.Dir(path), fallbackName)))
		if err := os.Remove(filepath.Join(filepath.Dir(path), writerName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.Join(retryErr, err)
		}
		return errors.Join(retryErr, Clear(path))
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
