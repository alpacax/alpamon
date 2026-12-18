package updater

import (
	"errors"
	"sync"
)

var packageHoldMu sync.Mutex

// LockPackageHold only needs to serialize local calls on Windows, where
// no supported package manager uses temporary holds.
func LockPackageHold() (func(), error) {
	if !packageHoldMu.TryLock() {
		return nil, errors.New("system update in progress")
	}
	return packageHoldMu.Unlock, nil
}
