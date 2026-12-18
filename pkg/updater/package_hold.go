package updater

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/alpacax/alpamon/v2/pkg/utils"
)

var ErrPackageHoldBusy = errors.New("a system update is running; retry after it finishes")

// PackageHoldPath locates the recovery record for a temporary package hold.
func PackageHoldPath() string {
	return filepath.Join(filepath.Dir(MarkerPath()), "system-update.hold")
}

// PackageHoldState distinguishes a confirmed hold from a command interrupted
// before its result could be recorded.
type PackageHoldState string

const (
	NoPackageHold PackageHoldState = ""
	HoldStarted   PackageHoldState = "started"
	HoldConfirmed PackageHoldState = "confirmed"
)

// PackageHold reads the last recorded state for the current package manager.
func PackageHold() (PackageHoldState, error) {
	data, err := readStateFile(PackageHoldPath())
	if errors.Is(err, os.ErrNotExist) {
		return NoPackageHold, nil
	}
	if err != nil {
		return NoPackageHold, err
	}
	for _, state := range []PackageHoldState{HoldStarted, HoldConfirmed} {
		if string(data) == utils.PackageManager+" "+string(state) {
			return state, nil
		}
	}
	return NoPackageHold, errors.New("unrecognized temporary package hold")
}

// SetPackageHold persists recovery state independently of a pinned upgrade.
func SetPackageHold(state PackageHoldState) error {
	path := PackageHoldPath()
	if state != NoPackageHold {
		return writeFileSynced(path, []byte(utils.PackageManager+" "+string(state)), 0600)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(filepath.Dir(path))
}
