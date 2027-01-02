package updater

import (
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/alpacax/alpamon/v2/pkg/version"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/windows"
)

const failedSuffix = ".failed"

// Keep a failed program out of the names eligible for recovery.
func restoreBinary(rollbackPath, currentPath string) error {
	failedPath := currentPath + failedSuffix
	if err := moveFileEx(currentPath, failedPath, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		return fmt.Errorf("failed to move running binary aside: %w", err)
	}
	// As during an update, the service path is briefly empty between moves.
	if err := moveFileEx(rollbackPath, currentPath, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		if rbErr := moveFileEx(failedPath, currentPath, windows.MOVEFILE_REPLACE_EXISTING); rbErr != nil {
			// Last resort so a binary is always in place: copy, not move.
			if cpErr := copyFile(failedPath, currentPath, 0o755); cpErr != nil {
				return fmt.Errorf("failed to restore the previous binary (%v), to put the current one back (%v) and to copy it back (%v)", err, rbErr, cpErr)
			}
		}
		return fmt.Errorf("failed to restore the previous binary: %w", err)
	}
	return nil
}

// RestorePrevious runs only after the Windows service fails its startup check.
// The updater keeps the previous program beside the service executable.
// A pinned update also keeps a separate copy across reboots.
// The service supplies its directory and file permission check.
func RestorePrevious(pinProgram func(string) (func(), error)) error {
	current, err := os.Executable()
	if err != nil {
		return err
	}
	if !strings.EqualFold(current, filepath.Join(os.Getenv("ProgramFiles"), "alpamon", "alpamon.exe")) {
		return errors.New("unexpected Windows service path")
	}
	p, markerErr := LoadPending()
	if p != nil && (p.Method != MethodBinary || !versionsEqual(p.ToVersion, version.Version)) {
		return errors.New("upgrade marker does not match this update")
	}
	previous := current + ".old"
	release, err := pinPrevious(pinProgram, previous, current)
	if err != nil {
		// A confirmed update can leave a backup behind. An unreadable
		// marker still permits the verified sibling if the marker exists.
		if p == nil {
			if markerErr == nil {
				return err
			}
			if _, statErr := os.Lstat(MarkerPath()); statErr != nil {
				return err
			}
		}
		previous = current + rollbackSuffix
		release, err = pinPrevious(pinProgram, previous, current)
		if err != nil {
			return err
		}
	}
	defer release()
	if err := restoreBinary(previous, current); err != nil {
		return err
	}
	if p != nil {
		p.RollbackClass = ClassHealthCheckFailed
		p.RollbackDetail = "The Windows installation check failed at startup. See Alpamon event 100."
		if err := WritePending(p); err != nil {
			log.Warn().Err(err).Msg("Could not record the reason for the rollback.")
		}
	}
	return nil
}

func pinPrevious(pinProgram func(string) (func(), error), previous, current string) (func(), error) {
	release, err := pinProgram(previous)
	if err != nil {
		return nil, err
	}
	if err := checkPrevious(previous, current); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func checkPrevious(previous, current string) error {
	if err := validateBinaryFormat(previous); err != nil {
		return err
	}
	info, err := buildinfo.ReadFile(previous)
	if err != nil || info.Path != "github.com/alpacax/alpamon/v2/cmd/alpamon" {
		return errors.New("the previous program is not Alpamon")
	}
	before, err := fileSHA256(previous)
	if err != nil {
		return err
	}
	now, err := fileSHA256(current)
	if err != nil {
		return err
	}
	if before == now {
		return errors.New("the previous program matches the current one")
	}
	return nil
}
