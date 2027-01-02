package identity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/alpacax/alpamon/v2/pkg/utils"
	"golang.org/x/sys/windows"
)

// Traverse access makes the directory handle participate in delete sharing.
const installationPathAccess = windows.FILE_READ_ATTRIBUTES | windows.FILE_TRAVERSE

type installationLock struct {
	file    *os.File
	parents []*os.File // Keep the resolved path open without delete sharing.
}

func resolveInstallationPath(path string) (string, error) {
	return filepath.Clean(path), nil
}

func (lock *installationLock) Close() error {
	var offset windows.Overlapped
	err := windows.UnlockFileEx(windows.Handle(lock.file.Fd()), 0, 1, 0, &offset)
	err = errors.Join(err, lock.file.Close())
	return errors.Join(err, closeWindowsInstallationPath(lock.parents))
}

func acquireLock(root string) (result *installationLock, err error) {
	parents, err := pinWindowsInstallationPath(root, installationPathAccess|windows.READ_CONTROL)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result == nil {
			err = errors.Join(err, closeWindowsInstallationPath(parents))
		}
	}()

	path, err := windows.UTF16PtrFromString(filepath.Join(root, lockFilename))
	if err != nil {
		return nil, err
	}
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	// The lock holds no proof material. Allow the service account and an
	// interactive administrator to contend on the same byte range.
	sid := owner.User.Sid.String()
	sddl := "O:" + sid + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + sid + ")"
	if strings.EqualFold(root, utils.DataDir()) {
		sddl = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	security := &windows.SecurityAttributes{SecurityDescriptor: sd}
	security.Length = uint32(unsafe.Sizeof(*security))
	handle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, security, windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("open installation lock: %w", err)
	}
	file := os.NewFile(uintptr(handle), lockFilename)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.NumberOfLinks != 1 {
		return nil, errors.Join(errors.New("unsafe installation lock file"), file.Close())
	}
	overlapped := &windows.Overlapped{}
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
	if err := windows.LockFileEx(handle, flags, 0, 1, 0, overlapped); err != nil {
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, errors.Join(ErrAlreadyRunning, file.Close())
		}
		return nil, errors.Join(fmt.Errorf("lock installation: %w", err), file.Close())
	}
	lock := &installationLock{file: file}
	trusted, err := utils.HandleOwnedByAdministrators(handle)
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	if !trusted {
		return nil, errors.Join(errors.New("unsafe installation lock owner"), lock.Close())
	}
	if err := checkWindowsWriteACL(windows.Handle(parents[len(parents)-1].Fd()), root, false); err != nil {
		return nil, errors.Join(fmt.Errorf("check installation directory ACL: %w", err), lock.Close())
	}
	lock.parents = parents
	return lock, nil
}

func pinWindowsInstallationPath(path string, access uint32) ([]*os.File, error) {
	var parents []*os.File
	if parent := filepath.Dir(path); parent != path {
		var err error
		parents, err = pinWindowsInstallationPath(parent, installationPathAccess)
		if err != nil {
			return nil, err
		}
	}
	directory, err := pinWindowsInstallationDirectory(path, access)
	if err != nil {
		return nil, errors.Join(err, closeWindowsInstallationPath(parents))
	}
	return append(parents, directory), nil
}

func closeWindowsInstallationPath(parents []*os.File) error {
	var err error
	for i := len(parents) - 1; i >= 0; i-- {
		err = errors.Join(err, parents[i].Close())
	}
	return err
}

func pinWindowsInstallationDirectory(path string, access uint32) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return nil, errors.Join(err, windows.CloseHandle(handle))
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, errors.Join(errors.New("unsafe installation directory"), windows.CloseHandle(handle))
	}
	return os.NewFile(uintptr(handle), path), nil
}

// PinProgram holds the service directory while the updater checks and restores
// a program. Program Files inherits write access for TrustedInstaller.
func PinProgram(path string) (func(), error) {
	dir := filepath.Dir(path)
	parents, err := pinWindowsInstallationPath(dir, installationPathAccess|windows.READ_CONTROL)
	if err != nil {
		return nil, err
	}
	if err = checkWindowsWriteACL(windows.Handle(parents[len(parents)-1].Fd()), dir, true); err == nil {
		err = checkInstallationFile(path, true)
	}
	if err != nil {
		return nil, errors.Join(err, closeWindowsInstallationPath(parents))
	}
	return func() { _ = closeWindowsInstallationPath(parents) }, nil
}

func checkDatabaseFile(path string) error { return checkInstallationFile(path, false) }

func checkInstallationFile(path string, program bool) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if !program && errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return err
	}
	var info windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(handle, &info)
	if err == nil && (info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.NumberOfLinks != 1) {
		err = errors.New("unsafe installation file")
	}
	if err == nil {
		err = checkWindowsWriteACL(handle, "", false)
	}
	return errors.Join(err, windows.CloseHandle(handle))
}

func checkWindowsWriteACL(handle windows.Handle, dir string, program bool) error {
	trusted, err := utils.HandleOwnedByAdministrators(handle)
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("installation state has no access control list")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	var installer *windows.SID
	if dir != "" && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		if system, err := windows.GetSystemDirectory(); program || (err == nil && strings.EqualFold(system, dir)) {
			installer, _, _, _ = windows.LookupSID("", `NT SERVICE\TrustedInstaller`)
			if owner, _, err := sd.Owner(); err == nil && installer != nil && windows.EqualSid(owner, installer) {
				trusted = true
			}
		}
	}
	if !trusted {
		return errors.New("untrusted owner of installation state")
	}
	const fileDeleteChild = 0x40
	const writeRights = windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.DELETE |
		windows.WRITE_DAC | windows.WRITE_OWNER | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES | fileDeleteChild
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if ace.Mask&writeRights == 0 {
				continue
			}
		default:
			return errors.New("unsupported access control entry on installation state")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
			windows.EqualSid(sid, user.User.Sid) || installer != nil && windows.EqualSid(sid, installer) ||
			(sid.IsWellKnown(windows.WinCreatorOwnerSid) && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0) {
			continue
		}
		return errors.New("installation state grants write access outside its trusted accounts")
	}
	return nil
}
