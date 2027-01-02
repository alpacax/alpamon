package utils

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// protectedDirSDDL makes Administrators the owner and grants full control to
// SYSTEM and Administrators. Children inherit those rights instead of the
// permissions on %ProgramData%, which allow local users to create files.
const protectedDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

const folderMessage = "Alpamon cannot verify this folder's permissions. Have an administrator set it aside, then retry with a clean folder."

var configDirSecured atomic.Bool

// FolderError gives the administrator a recovery action without exposing file contents.
func FolderError(path string) error {
	return fmt.Errorf("%s: %s", path, folderMessage)
}

// releasePin releases a read-only handle. There are no pending writes to flush.
func releasePin(pin io.Closer) { _ = pin.Close() }

// openConfigRoot pins the installation directory while the caller uses its files.
// A missing directory is allowed only for callers that won't create anything.
func openConfigRoot(create bool) (*os.Root, error) {
	pd, err := os.OpenRoot(windowsProgramData())
	if err != nil {
		return nil, FolderError(ConfigDir())
	}
	defer releasePin(pd)
	return managedDir(pd, "alpamon", create)
}

func secureManagedDir(parent *os.Root, name string) (*os.Root, error) {
	return managedDir(parent, name, true)
}

func managedDir(parent *os.Root, name string, create bool) (*os.Root, error) {
	path := filepath.Join(parent.Name(), name)
	if create {
		f, err := openPrivate(parent, name, true, windows.FILE_CREATE)
		if err == nil {
			if err := f.Close(); err != nil {
				return nil, FolderError(path)
			}
		} else if !errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
			return nil, FolderError(path)
		}
	}
	before, err := parent.Lstat(name)
	if !create && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !before.IsDir() {
		return nil, FolderError(path)
	}
	// Pin the entry without following reparse points while obtaining the
	// longer-lived Root. OpenRoot also denies delete sharing.
	pin, err := openPrivate(parent, name, true, windows.FILE_OPEN)
	if err != nil {
		return nil, FolderError(path)
	}
	defer releasePin(pin)
	if !verifiedObject(pin, before, true) {
		return nil, FolderError(path)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, FolderError(path)
	}
	dir, err := root.Open(".")
	if err == nil {
		defer releasePin(dir)
		if verifiedObject(dir, before, true) {
			return root, nil
		}
	}
	releasePin(root)
	return nil, FolderError(path)
}

// Create relative to the pinned parent so creation and ACL assignment are one operation.
func openPrivate(root *os.Root, name string, directory bool, disposition uint32) (*os.File, error) {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || strings.ContainsAny(name, "/\\:") {
		return nil, os.ErrInvalid
	}
	parent, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer releasePin(parent)
	component, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	sddl := "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	options := uint32(windows.FILE_NON_DIRECTORY_FILE)
	access := uint32(windows.FILE_GENERIC_WRITE)
	if directory {
		sddl = protectedDirSDDL
		options = windows.FILE_DIRECTORY_FILE
		access = windows.FILE_GENERIC_READ | windows.FILE_TRAVERSE
	}
	attrs := windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(parent.Fd()), ObjectName: component,
		Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE}
	if disposition == windows.FILE_CREATE {
		attrs.SecurityDescriptor, err = windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return nil, err
		}
	} else if !directory {
		access = windows.FILE_GENERIC_READ
	}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var h windows.Handle
	err = windows.NtCreateFile(&h, access, &attrs, &windows.IO_STATUS_BLOCK{}, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, disposition,
		options|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), filepath.Join(root.Name(), name)), nil
}

func verifiedObject(file *os.File, before os.FileInfo, directory bool) bool {
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) || info.IsDir() != directory {
		return false
	}
	h := windows.Handle(file.Fd())
	var attr windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &attr) != nil || attr.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(!directory && attr.NumberOfLinks != 1) {
		return false
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	return protectedConfigACL(sd, directory)
}

func protectedConfigACL(sd *windows.SECURITY_DESCRIPTOR, directory bool) bool {
	owner, _, err := sd.Owner()
	if err != nil || !owner.IsWellKnown(windows.WinLocalSystemSid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return false
	}
	control, _, err := sd.Control()
	if err != nil || (directory && control&windows.SE_DACL_PROTECTED == 0) {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 2 {
		return false
	}
	const fileAllAccess = 0x1f01ff
	const inherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	var system, admins bool
	for i := uint32(0); i < 2; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask != fileAllAccess {
			return false
		}
		flags := ace.Header.AceFlags
		if directory && flags != inherit || !directory && flags != 0 && flags != windows.INHERITED_ACE && flags != inherit {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		system = system || sid.IsWellKnown(windows.WinLocalSystemSid)
		admins = admins || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
	}
	return system && admins
}

// checkConfigFile permits absence, including an initial registration.
func checkConfigFile(root *os.Root, name string) error {
	before, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil && before.Mode().IsRegular() {
		f, err := openPrivate(root, name, false, windows.FILE_OPEN)
		if err == nil {
			defer releasePin(f)
			if verifiedObject(f, before, false) {
				return nil
			}
		}
	}
	return FolderError(root.Name())
}

// SecureConfigDir never creates data on startup. Its absence selects the
// installation in the working directory, including on the next restart.
func SecureConfigDir() error {
	return prepareDirectories(false)
}

func ensurePlatformDirectories() error { return prepareDirectories(true) }

func prepareDirectories(register bool) error {
	release, err := pinInstallation("alpamon.conf", register)
	if err != nil {
		return err
	}
	release()
	return nil
}

// PinInstallation keeps the checked directory open until the agent exits.
func PinInstallation(configName string) (func(), error) {
	return pinInstallation(configName, false)
}

func pinInstallation(configName string, register bool) (func(), error) {
	configDirSecured.Store(false)
	root, err := openConfigRoot(true)
	if err != nil {
		return nil, err
	}
	if err := checkConfigFile(root, configName); err != nil {
		releasePin(root)
		return nil, err
	}
	if err := prepareChildren(root, register); err != nil {
		releasePin(root)
		return nil, err
	}
	return func() { releasePin(root) }, nil
}

func prepareChildren(root *os.Root, register bool) error {
	run, err := secureManagedDir(root, "run")
	if err != nil {
		return err
	}
	defer releasePin(run)
	logDir, logErr := secureManagedDir(root, "log")
	if logErr != nil && register {
		return logErr
	}
	if logDir != nil {
		defer releasePin(logDir)
	}
	data, err := managedDir(root, "data", register)
	if err != nil || data == nil {
		return err
	}
	defer releasePin(data)
	configDirSecured.Store(logErr == nil)
	return nil
}

// ConfigDirSecured checks the current directories again before upgrade work.
func ConfigDirSecured() bool {
	if !configDirSecured.Load() {
		return false
	}
	root, err := openConfigRoot(false)
	if err != nil || root == nil {
		return false
	}
	defer releasePin(root)
	for _, name := range []string{"data", "run", "log"} {
		child, err := managedDir(root, name, false)
		if err != nil || child == nil {
			return false
		}
		if err := child.Close(); err != nil {
			return false
		}
	}
	return checkConfigFile(root, "alpamon.conf") == nil
}

// OwnerOnlyFileACL reports whether the DACL is protected from inheritance and
// contains exactly one allowance for the owner.
func OwnerOnlyFileACL(sd *windows.SECURITY_DESCRIPTOR) bool {
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		return false
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		return false
	}
	return windows.EqualSid(owner, (*windows.SID)(unsafe.Pointer(&ace.SidStart)))
}

// HandleOwnedByAdministrators reports whether the open file h is owned by
// SYSTEM, the Administrators group, or the account this process runs as (the
// service runs as SYSTEM; an interactive run owns what it writes).
func HandleOwnedByAdministrators(h windows.Handle) (bool, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	return trustedACLOwner(sd)
}

func trustedACLOwner(sd *windows.SECURITY_DESCRIPTOR) (bool, error) {
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return true, nil
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	return windows.EqualSid(owner, user.User.Sid), nil
}

// PinConfigFiles holds the installation directory across reads and rollback.
// Without creation, a nil release means the installation is absent.
func PinConfigFiles(create bool, paths ...string) (func(), error) {
	root, err := openConfigRoot(create)
	if err != nil {
		return nil, err
	}
	if root == nil {
		return nil, nil
	}
	for _, path := range paths {
		if !strings.EqualFold(filepath.Dir(path), ConfigDir()) {
			releasePin(root)
			return nil, FolderError(path)
		}
		if err := checkConfigFile(root, filepath.Base(path)); err != nil {
			releasePin(root)
			return nil, err
		}
	}
	return func() { releasePin(root) }, nil
}

// WriteManagedConfig leaves configuration outside ProgramData to the ordinary writer.
func WriteManagedConfig(path string, content []byte) (bool, error) {
	if !strings.EqualFold(filepath.Dir(path), ConfigDir()) {
		return false, nil
	}
	root, err := openConfigRoot(false)
	if err != nil || root == nil {
		return true, FolderError(ConfigDir())
	}
	defer releasePin(root)
	name := filepath.Base(path)
	if err := checkConfigFile(root, name); err != nil {
		return true, err
	}
	tmp := name + ".new-" + rand.Text()
	f, err := openPrivate(root, tmp, false, windows.FILE_CREATE)
	if err != nil {
		return true, fmt.Errorf("create configuration: %w", err)
	}
	defer func() { _ = root.Remove(tmp) }()
	if _, err = f.Write(content); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return true, fmt.Errorf("write configuration: %w", err)
	}
	return true, root.Rename(tmp, name)
}
