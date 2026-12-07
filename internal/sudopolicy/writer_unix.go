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

var errReadRegistration = errors.New("could not read server registration")

type policyWriter struct {
	mu           sync.Mutex
	path         string
	credential   string
	registration config.ServerConfig
	retry        string
	primary      string
	fallback     string
	generation   string
	active       string
	cleanRetry   bool
}

// OpenWriter binds policy writes to the registration loaded by the daemon.
// registration.URL is the normalized URL from the loaded settings.
func OpenWriter(path, credential, retryPath string, registration config.ServerConfig) (func(bool, int) error, bool, error) {
	writer := &policyWriter{
		path:         path,
		credential:   credential,
		registration: registration,
		retry:        retryPath,
		primary:      filepath.Join(filepath.Dir(path), writerName),
		fallback:     filepath.Join(filepath.Dir(path), fallbackName),
		generation:   rand.Text(),
	}
	allowed, err := writer.current()
	if !allowed && !errors.Is(err, errReadRegistration) {
		return nil, true, err
	}

	// Reserve retry authority before attempting the policy lock. A retry may
	// promote this lease, but only a new startup can reserve one.
	reserveErr := reserveRetry(retryPath, writer.generation)
	if reserveErr == nil {
		writer.active = retryPath
	}
	if err != nil {
		if writer.active == "" {
			return nil, true, errors.Join(err, reserveErr)
		}
		return writer.write, true, err
	}
	blocked := true
	err = locked(path, func() error {
		allowed, err := writer.current()
		if !allowed {
			if !errors.Is(err, errReadRegistration) {
				writer.active = ""
			}
			return err
		}
		var loadErr error
		blocked, loadErr = Load(path, registration.URL)
		return errors.Join(loadErr, writer.initialize())
	})
	if writer.active == "" {
		return nil, blocked, errors.Join(err, reserveErr)
	}
	return writer.write, blocked, err
}

func (w *policyWriter) initialize() error {
	var err error
	if w.active == "" {
		err = removeIfPresent(w.retry)
	}
	if err == nil {
		err = w.promote()
	}
	if err == nil || w.active != "" {
		return err
	}

	fallbackErr := os.WriteFile(w.fallback, []byte(w.generation), 0600)
	if fallbackErr == nil {
		w.active = w.fallback
		w.cleanRetry = true
	}
	return errors.Join(err, fallbackErr)
}

// current checks the lease and registration. Only the initial open can check
// a registration without a lease. Writes check both under the directory lock.
func (w *policyWriter) current() (bool, error) {
	if w.active != "" {
		token, err := os.ReadFile(w.active)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if string(token) != w.generation {
			return false, nil
		}
	}
	registration, err := readRegistration(w.credential)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	registration.URL = config.NormalizeServerURL(registration.URL)
	return *registration == w.registration, nil
}

func (w *policyWriter) promote() error {
	if w.active != w.fallback {
		if err := removeIfPresent(w.fallback); err != nil {
			return err
		}
	}
	if err := os.WriteFile(w.primary, []byte(w.generation), 0600); err != nil {
		return err
	}
	if w.active != "" {
		if err := removeIfPresent(w.active); err != nil {
			return err
		}
	}
	w.active = w.primary
	return nil
}

func (w *policyWriter) write(value bool, owner int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active == "" {
		return nil
	}
	return locked(w.path, func() error {
		allowed, err := w.current()
		if err != nil {
			return err
		}
		if !allowed {
			w.active = ""
			return nil
		}
		if w.active != w.primary {
			if err := w.promote(); err != nil {
				return err
			}
		}
		if value {
			err = Store(w.path, w.registration.URL, owner)
		} else {
			err = Clear(w.path)
		}
		if w.cleanRetry {
			cleanupErr := clearRetryObstruction(w.retry)
			w.cleanRetry = cleanupErr != nil
			return errors.Join(err, cleanupErr)
		}
		return err
	})
}

func reserveRetry(path, generation string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return errors.Join(err, file.Close())
	}
	if !info.Mode().IsRegular() {
		return errors.Join(errors.New("sudo policy retry lease is not a regular file"), file.Close())
	}
	if err = file.Truncate(0); err == nil {
		_, err = file.WriteString(generation)
	}
	return errors.Join(err, file.Close())
}

// A regular retry file can belong to a newer startup.
func clearRetryObstruction(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode().IsRegular() {
		return err
	}
	return removeIfPresent(path)
}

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

// Keep registration identity in memory and exclude config contents from errors.
func readRegistration(path string) (*config.ServerConfig, error) {
	registration, err := config.ReadServer(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errReadRegistration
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

// RevokeWriter retires the writer without changing the saved block.
func RevokeWriter(path, retryPath string) error {
	return revoke(path, retryPath, nil)
}

func revoke(path, retryPath string, cleanPolicy func() error) error {
	// A startup retry may hold a lease even while the policy directory is absent.
	startupErr := removeIfPresent(retryPath)
	err := locked(path, func() error {
		retryErr := errors.Join(removeIfPresent(retryPath), removeIfPresent(filepath.Join(filepath.Dir(path), fallbackName)))
		if err := removeIfPresent(filepath.Join(filepath.Dir(path), writerName)); err != nil {
			return errors.Join(retryErr, err)
		}
		if cleanPolicy == nil {
			return retryErr
		}
		return errors.Join(retryErr, cleanPolicy())
	})
	if errors.Is(err, os.ErrNotExist) {
		return startupErr
	}
	return err
}
