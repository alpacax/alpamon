package utils

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/windows"
)

const protectedDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
const protectedFileSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
const folderMessage = "Alpamon cannot verify this folder's permissions. Have an administrator set it aside, then retry with a clean folder."

func FolderError(path string) error { return fmt.Errorf("%s: %s", path, folderMessage) }

func folderFailure(path string, err error) error {
	return fmt.Errorf("%w (%w)", FolderError(path), err)
}

func releasePin(pin io.Closer) { _ = pin.Close() }

func openConfigRoot(create bool) (*os.Root, error) {
	pd, err := os.OpenRoot(windowsProgramData())
	if err != nil {
		return nil, folderFailure(ConfigDir(), err)
	}
	defer releasePin(pd)
	return managedDir(pd, "alpamon", create)
}

func managedDir(parent *os.Root, name string, create bool) (*os.Root, error) {
	path := filepath.Join(parent.Name(), name)
	if create {
		f, err := openPrivate(parent, name, true, windows.FILE_CREATE, windows.FILE_TRAVERSE)
		if err == nil {
			releasePin(f)
		} else if !errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
			return nil, folderFailure(path, err)
		}
	}
	before, err := parent.Lstat(name)
	if !create && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, folderFailure(path, err)
	}
	if !before.IsDir() {
		return nil, FolderError(path)
	}
	pin, err := checkEntry(parent, name, before, false)
	if err != nil {
		return nil, folderFailure(path, err)
	}
	defer releasePin(pin)
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, folderFailure(path, err)
	}
	dir, err := root.Open(".")
	if err == nil {
		defer releasePin(dir)
		var sd *windows.SECURITY_DESCRIPTOR
		sd, err = verifiedObject(dir, before)
		if err == nil && protectedConfigACL(sd, true) {
			return root, nil
		}
	}
	releasePin(root)
	if err != nil {
		return nil, folderFailure(path, err)
	}
	return nil, FolderError(path)
}

func openPrivate(root *os.Root, name string, directory bool, disposition, access uint32) (*os.File, error) {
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
	sddl := protectedFileSDDL
	options := uint32(windows.FILE_NON_DIRECTORY_FILE)
	access |= windows.SYNCHRONIZE
	if directory {
		sddl = protectedDirSDDL
		options = windows.FILE_DIRECTORY_FILE
	}
	attrs := windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(parent.Fd()), ObjectName: component,
		Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE}
	if disposition == windows.FILE_CREATE {
		attrs.SecurityDescriptor, err = windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return nil, err
		}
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

func verifiedObject(file *os.File, before os.FileInfo) (*windows.SECURITY_DESCRIPTOR, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, info) || !info.IsDir() && !info.Mode().IsRegular() {
		return nil, errors.New("unexpected entry")
	}
	h := windows.Handle(file.Fd())
	var attr windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &attr); err != nil {
		return nil, err
	}
	if attr.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || !info.IsDir() && attr.NumberOfLinks != 1 {
		return nil, errors.New("unexpected link")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	if !managedOwner(sd) {
		return nil, errors.New("unexpected owner")
	}
	return sd, nil
}

func managedOwner(sd *windows.SECURITY_DESCRIPTOR) bool {
	owner, _, err := sd.Owner()
	return err == nil && (owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid))
}

// checkEntry returns the pinned entry. Configuration gets a new file when its permissions differ.
func checkEntry(root *os.Root, name string, before os.FileInfo, config bool) (*os.File, error) {
	dir := before.IsDir()
	if !dir && !before.Mode().IsRegular() {
		return nil, errors.New("unexpected entry")
	}
	access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
	if config {
		access |= windows.FILE_READ_DATA
	} else {
		access |= windows.WRITE_DAC
	}
	if dir {
		access |= windows.FILE_TRAVERSE
	}
	f, err := openPrivate(root, name, dir, windows.FILE_OPEN, access)
	if err != nil {
		return nil, err
	}
	sd, err := verifiedObject(f, before)
	if err != nil {
		releasePin(f)
		return nil, err
	}
	if protectedConfigACL(sd, dir) {
		return f, nil
	}
	if config {
		content, readErr := io.ReadAll(f)
		releasePin(f)
		if readErr != nil {
			return nil, readErr
		}
		defer clear(content)
		if err := writeConfig(root, name, content); err != nil {
			return nil, err
		}
		before, err = root.Lstat(name)
		if err != nil {
			return nil, err
		}
		f, err = openPrivate(root, name, false, windows.FILE_OPEN, access)
		if err != nil {
			return nil, err
		}
	} else {
		sddl := protectedFileSDDL
		if dir {
			sddl = protectedDirSDDL
		}
		desired, err := windows.SecurityDescriptorFromString(sddl)
		if err == nil {
			err = windows.SetKernelObjectSecurity(windows.Handle(f.Fd()), windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, desired)
		}
		if err != nil {
			releasePin(f)
			return nil, err
		}
	}
	sd, err = verifiedObject(f, before)
	if err != nil || !protectedConfigACL(sd, dir) {
		releasePin(f)
		if err == nil {
			err = errors.New("could not confirm permissions")
		}
		return nil, err
	}
	log.Warn().Str("path", f.Name()).Msg("Restored Alpamon permissions.")
	return f, nil
}

func protectedConfigACL(sd *windows.SECURITY_DESCRIPTOR, directory bool) bool {
	if !managedOwner(sd) {
		return false
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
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
		if directory && flags != inherit || !directory && flags != 0 && flags != inherit {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		system = system || sid.IsWellKnown(windows.WinLocalSystemSid)
		admins = admins || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
	}
	return system && admins
}

func checkConfigFile(root *os.Root, name string) error {
	before, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	path := filepath.Join(root.Name(), name)
	if err != nil {
		return folderFailure(path, err)
	}
	if !before.Mode().IsRegular() {
		return FolderError(path)
	}
	f, err := checkEntry(root, name, before, true)
	if err != nil {
		return folderFailure(path, err)
	}
	releasePin(f)
	return nil
}

func SecureConfigDir() error { return ensurePlatformDirectories(false) }

func ensurePlatformDirectories(createData bool) error {
	release, err := pinInstallation("alpamon.conf", createData)
	if err == nil {
		release()
	}
	return err
}

func PinInstallation(configName string) (func(), error) { return pinInstallation(configName, false) }

func pinInstallation(configName string, createData bool) (func(), error) {
	root, err := openConfigRoot(true)
	if err != nil {
		return nil, err
	}
	if err = checkConfigFile(root, configName); err == nil {
		err = prepareChildren(root, createData)
	}
	if err != nil {
		releasePin(root)
		return nil, err
	}
	return func() { releasePin(root) }, nil
}

func prepareChildren(root *os.Root, createData bool) error {
	for _, name := range []string{"data", "run", "log"} {
		child, err := managedDir(root, name, name != "data" || createData)
		if err != nil {
			if name == "log" && !createData {
				log.Warn().Err(err).Msg("Alpamon log directory unavailable.")
				continue
			}
			return err
		}
		if child == nil {
			continue
		}
		if name != "log" {
			err = checkContents(child, name == "data")
		}
		releasePin(child)
		if err != nil {
			return err
		}
	}
	return nil
}

func checkContents(root *os.Root, data bool) error {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return folderFailure(root.Name(), err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if data && strings.EqualFold(name, "identity") {
			continue
		}
		before, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		path := filepath.Join(root.Name(), name)
		if err != nil {
			return folderFailure(path, err)
		}
		f, err := checkEntry(root, name, before, false)
		if err != nil {
			return folderFailure(path, err)
		}
		releasePin(f)
	}
	return nil
}

// ConfigDirSecured checks the current directories before upgrade work.
func ConfigDirSecured() bool {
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
		releasePin(child)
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
	return true, writeConfig(root, name, content)
}

func writeConfig(root *os.Root, name string, content []byte) error {
	tmp := name + ".new-" + rand.Text()
	f, err := openPrivate(root, tmp, false, windows.FILE_CREATE, windows.FILE_GENERIC_WRITE)
	if err != nil {
		return fmt.Errorf("create configuration: %w", err)
	}
	defer func() { _ = root.Remove(tmp) }()
	if _, err = f.Write(content); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("write configuration: %w", err)
	}
	return root.Rename(tmp, name)
}

// RemoveLocalConfig removes the local registration without reading it.
func RemoveLocalConfig(path string) error {
	if !strings.EqualFold(filepath.Dir(path), ConfigDir()) {
		return FolderError(path)
	}
	pd, err := os.OpenRoot(windowsProgramData())
	if err != nil {
		return err
	}
	defer releasePin(pd)
	dir, err := openPrivate(pd, "alpamon", true, windows.FILE_OPEN, windows.FILE_GENERIC_READ|windows.FILE_TRAVERSE)
	if err != nil {
		return err
	}
	defer releasePin(dir)
	var attrs windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(windows.Handle(dir.Fd()), &attrs) != nil || attrs.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return FolderError(ConfigDir())
	}
	root, err := os.OpenRoot(ConfigDir())
	if err != nil {
		return err
	}
	defer releasePin(root)
	name := filepath.Base(path)
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return FolderError(path)
	}
	return root.Remove(name)
}
