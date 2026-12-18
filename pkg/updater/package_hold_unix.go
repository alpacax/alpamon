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
	dir := filepath.Dir(PackageHoldPath())
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(PackageHoldPath()+".lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
