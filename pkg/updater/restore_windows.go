package updater

import (
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/alpacax/alpamon/v2/pkg/version"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/windows"
)

// restoreBinary puts the rollback copy back in place. The running executable
// cannot be overwritten, so it is moved aside to ".old" first, as the swap
// does; CleanupStaleOld removes it on the next start.
func restoreBinary(rollbackPath, currentPath string) error {
	oldPath := currentPath + ".old"
	_ = os.Remove(oldPath)
	if err := moveFileEx(currentPath, oldPath, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		return fmt.Errorf("failed to move running binary aside: %w", err)
	}
	if err := moveFileEx(rollbackPath, currentPath, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		if rbErr := moveFileEx(oldPath, currentPath, windows.MOVEFILE_REPLACE_EXISTING); rbErr != nil {
			// Last resort so a binary is always in place: copy, not move.
			if cpErr := copyFile(oldPath, currentPath, 0o755); cpErr != nil {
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
	previous := current + ".old"
	p, _ := LoadPending()
	if p != nil && (p.Method != MethodBinary || !versionsEqual(p.ToVersion, version.Version)) {
		return errors.New("upgrade marker does not match this update")
	}
	if _, err := os.Lstat(previous); errors.Is(err, os.ErrNotExist) && p != nil {
		previous = p.RollbackPath
	}
	release, err := pinProgram(previous)
	if err != nil {
		return err
	}
	defer release()
	if err := checkPrevious(previous, current); err != nil {
		return err
	}
	if err := swapPrograms(previous, current); err != nil {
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

// Windows keeps the running image open. Commit all three moves together
// so an interrupted restore leaves a program at the service path. Closing
// the last transaction handle without committing rolls back every move.
func swapPrograms(previous, current string) error {
	ktm := windows.NewLazySystemDLL("ktmw32.dll")
	create, commit := ktm.NewProc("CreateTransaction"), ktm.NewProc("CommitTransaction")
	move := windows.NewLazySystemDLL("kernel32.dll").NewProc("MoveFileTransactedW")
	if err := errors.Join(create.Find(), commit.Find(), move.Find()); err != nil {
		return err
	}
	tx, _, err := create.Call(0, 0, 0, 0, 0, 0, 0)
	if windows.Handle(tx) == windows.InvalidHandle {
		return err
	}
	defer func() { _ = windows.CloseHandle(windows.Handle(tx)) }()
	stage := current + ".new"
	for _, pair := range [][2]string{{previous, stage}, {current, current + ".old"}, {stage, current}} {
		from, err := windows.UTF16PtrFromString(pair[0])
		if err != nil {
			return err
		}
		to, err := windows.UTF16PtrFromString(pair[1])
		if err != nil {
			return err
		}
		if ok, _, err := move.Call(uintptr(unsafe.Pointer(from)), uintptr(unsafe.Pointer(to)), 0, 0, 0, tx); ok == 0 {
			return err
		}
	}
	if ok, _, err := commit.Call(tx); ok == 0 {
		return err
	}
	return nil
}
