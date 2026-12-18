//go:build !windows

package updater

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// LockPackageHold prevents another process from recovering an active hold.
// This lock is independent of the agent upgrade and restart guard.
func LockPackageHold() (func(), error) {
	return lockHoldFile(".lock", unix.LOCK_EX)
}

// UsePackageHold keeps an overlapping update from losing the hold it relies on.
func UsePackageHold() (func(), error) {
	return lockHoldFile(".release.lock", unix.LOCK_SH)
}

// LockPackageRelease allows unholding only when no other update uses the hold.
func LockPackageRelease() (func(), error) {
	return lockHoldFile(".release.lock", unix.LOCK_EX)
}

func lockHoldFile(suffix string, mode int) (func(), error) {
	dir := filepath.Dir(PackageHoldPath())
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(PackageHoldPath()+suffix, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), mode|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if err == unix.EWOULDBLOCK {
			return nil, ErrPackageHoldBusy
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
