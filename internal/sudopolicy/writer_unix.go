//go:build !windows

package sudopolicy

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/alpacax/alpamon/v2/pkg/config"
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

func OpenWriter(path, workspace, credential, retryPath string) (func(bool, int) error, bool, error) {
	registration, registrationErr := readRegistration(credential)
	write, blocked, err := openWriter(path, workspace, credential, retryPath, nil)
	if write != nil || err == nil {
		return write, blocked, err
	}
	if registrationErr != nil {
		return nil, blocked, errors.Join(err, registrationErr)
	}

	// Retry initialization only while the startup registration is still current.
	var mu sync.Mutex
	return func(value bool, owner int) error {
		mu.Lock()
		defer mu.Unlock()
		if write == nil && registration != nil {
			next, _, err := openWriter(path, workspace, credential, retryPath, registration)
			if next == nil && err != nil {
				return err
			}
			write = next
			registration = nil
		}
		if write == nil {
			return nil
		}
		return write(value, owner)
	}, blocked, err
}

func openWriter(path, workspace, credential, retryPath string, expected *config.ServerConfig) (write func(bool, int) error, blocked bool, err error) {
	blocked = true
	err = locked(path, func() error {
		if expected != nil {
			current, err := readRegistration(credential)
			if errors.Is(err, os.ErrNotExist) || err == nil && *current != *expected {
				return nil
			}
			if err != nil {
				return err
			}
		}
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
		var registration *config.ServerConfig
		if pending {
			var readErr error
			registration, readErr = readRegistration(credential)
			if readErr != nil {
				return errors.Join(loadErr, initErr, readErr)
			}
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
					currentRegistration, err := readRegistration(credential)
					if errors.Is(err, os.ErrNotExist) {
						return nil
					}
					if err != nil {
						return err
					}
					if *currentRegistration != *registration {
						return nil
					}
					if err := os.WriteFile(lease, []byte(generation), 0600); err != nil {
						return err
					}
					if err := removeIfPresent(activeRetry); err != nil {
						return err
					}
					pending = false
					registration = nil
				}
				var persistErr error
				if value {
					persistErr = Store(path, workspace, owner)
				} else {
					persistErr = Clear(path)
				}
				if activeRetry == fallback {
					cleanupErr := removeIfPresent(retryPath)
					if cleanupErr == nil {
						activeRetry = retryPath
					}
					return errors.Join(persistErr, cleanupErr)
				}
				return persistErr
			})
		}
		return errors.Join(loadErr, initErr)
	})
	return
}

// Keep registration identity in memory and exclude config contents from errors.
func readRegistration(path string) (*config.ServerConfig, error) {
	registration, err := config.ReadServer(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("could not read server registration")
	}
	return registration, err
}

func removeIfPresent(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func Revoke(path, retryPath string) error {
	return revoke(path, retryPath, func() error { return Clear(path) })
}

// RevokeExcept retires the writer and preserves the saved block for workspace.
func RevokeExcept(path, retryPath, workspace string) error {
	return revoke(path, retryPath, func() error {
		_, err := Load(path, workspace)
		return err
	})
}

func revoke(path, retryPath string, cleanPolicy func() error) error {
	err := locked(path, func() error {
		retryErr := errors.Join(removeIfPresent(retryPath), removeIfPresent(filepath.Join(filepath.Dir(path), fallbackName)))
		if err := os.Remove(filepath.Join(filepath.Dir(path), writerName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.Join(retryErr, err)
		}
		return errors.Join(retryErr, cleanPolicy())
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
