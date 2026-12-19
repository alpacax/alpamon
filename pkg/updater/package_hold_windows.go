package updater

import "sync"

var packageHoldMu sync.Mutex
var packageReleaseMu sync.RWMutex

// LockPackageHold only needs to serialize local calls on Windows, where
// no supported package manager uses temporary holds.
func LockPackageHold() (func(), error) {
	if !packageHoldMu.TryLock() {
		return nil, ErrPackageHoldBusy
	}
	return packageHoldMu.Unlock, nil
}

func UsePackageHold() (func(), error) {
	if !packageReleaseMu.TryRLock() {
		return nil, ErrPackageHoldBusy
	}
	return packageReleaseMu.RUnlock, nil
}

func LockPackageRelease() (func(), error) {
	if !packageReleaseMu.TryLock() {
		return nil, ErrPackageHoldBusy
	}
	return packageReleaseMu.Unlock, nil
}
