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
const folderMessage = "Alpamon cannot verify this folder's permissions. Have an administrator set it aside. Moving the installation folder removes the local registration. Run alpamon register with the workspace URL and token. Delete the previous server in the console if still listed."

// FolderError names the entry that failed the installation check.
type FolderError string

func (e FolderError) Error() string { return string(e) + ": " + folderMessage }

// UpdateCheckReason omits new registration instructions on an existing server.
func UpdateCheckReason(err error) string {
	if path, ok := errors.AsType[FolderError](err); ok {
		return fmt.Sprintf("Check permissions on %s before retrying.", string(path))
	}
	return err.Error()
}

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
	return managedDir(pd, "alpamon", create, installationRoot)
}

type entryKind uint8

const (
	installationRoot entryKind = iota
	managedChild
	topEntry
	logEntry
	runEntry
	configuration
)

func managedDir(parent *os.Root, name string, create bool, kind entryKind) (*os.Root, error) {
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
	pin, err := checkEntry(parent, name, before, kind)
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
		sd, err = verifiedObject(dir, before, kind)
		if err == nil && protectedConfigACL(sd, true, kind) {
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

func verifiedObject(file *os.File, before os.FileInfo, kind entryKind) (*windows.SECURITY_DESCRIPTOR, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, info) || info.Mode().Type() != before.Mode().Type() {
		return nil, errors.New("unexpected entry")
	}
	h := windows.Handle(file.Fd())
	var attr windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &attr); err != nil {
		return nil, err
	}
	// File.Stat maps the AF_UNIX reparse tag to ModeSocket on this handle.
	socket := kind == runEntry && info.Mode().Type() == os.ModeSocket
	reparse := attr.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	if reparse != socket || !info.IsDir() && attr.NumberOfLinks != 1 {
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

// checkEntry returns a handle the caller must keep open while using the entry.
func checkEntry(root *os.Root, name string, before os.FileInfo, kind entryKind) (*os.File, error) {
	dir := before.IsDir()
	socket := kind == runEntry && before.Mode().Type() == os.ModeSocket
	if !dir && !before.Mode().IsRegular() && !socket {
		return nil, errors.New("unexpected entry")
	}
	access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
	if kind == configuration {
		access |= windows.FILE_READ_DATA
	} else {
		access |= windows.WRITE_DAC
	}
	if dir {
		access |= windows.FILE_TRAVERSE
	}
	f, err := openPrivate(root, name, dir, windows.FILE_OPEN, access)
	if entryGone(err) {
		return nil, errEntryGone
	}
	if err != nil {
		return nil, err
	}
	sd, err := verifiedObject(f, before, kind)
	if err != nil {
		releasePin(f)
		return nil, err
	}
	if protectedConfigACL(sd, dir, kind) {
		return f, nil
	}
	if kind == configuration {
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
	sd, err = verifiedObject(f, before, kind)
	if err != nil || !protectedConfigACL(sd, dir, kind) {
		releasePin(f)
		if err == nil {
			err = errors.New("could not confirm permissions")
		}
		return nil, err
	}
	log.Warn().Str("path", f.Name()).Msg("Restored Alpamon permissions.")
	return f, nil
}

func protectedConfigACL(sd *windows.SECURITY_DESCRIPTOR, directory bool, kind entryKind) bool {
	if !managedOwner(sd) {
		return false
	}
	control, _, err := sd.Control()
	inherited := control&windows.SE_DACL_PROTECTED == 0
	if err != nil || inherited && kind == installationRoot {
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
		if inherited {
			if flags&windows.INHERITED_ACE == 0 {
				return false
			}
			flags &^= windows.INHERITED_ACE
		}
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
	return checkFile(root, name, configuration)
}

func checkFile(root *os.Root, name string, kind entryKind) error {
	before, err := root.Lstat(name)
	if entryGone(err) {
		return nil
	}
	path := filepath.Join(root.Name(), name)
	if err != nil {
		return folderFailure(path, err)
	}
	if kind == configuration && !before.Mode().IsRegular() {
		return FolderError(path)
	}
	f, err := checkEntry(root, name, before, kind)
	if errors.Is(err, errEntryGone) {
		return nil
	}
	if err != nil {
		return folderFailure(path, err)
	}
	releasePin(f)
	return nil
}

func SecureConfigDir() error { return ensurePlatformDirectories(false) }

func ensurePlatformDirectories(createData bool) error {
	root, err := pinInstallation(createData, false)
	if err == nil {
		releasePin(root)
	}
	return err
}

// The agent supplies the store check so utilities and plugins need no database dependency.
var CheckInstallationIdentity func() (string, error)

func PinInstallation() (func(), error) {
	root, err := pinInstallation(false, true)
	if err != nil {
		return nil, err
	}
	if err = checkContents(root, topEntry); err == nil && CheckInstallationIdentity != nil {
		_, err = CheckInstallationIdentity()
	}
	if err != nil {
		releasePin(root)
		return nil, err
	}
	return func() { releasePin(root) }, nil
}

func pinInstallation(createData, startup bool) (*os.Root, error) {
	root, err := openConfigRoot(true)
	if err != nil {
		return nil, err
	}
	if err = checkConfigFile(root, "alpamon.conf"); err == nil {
		err = prepareChildren(root, createData, startup)
	}
	if err != nil {
		releasePin(root)
		return nil, err
	}
	return root, nil
}

func prepareChildren(root *os.Root, createData, startup bool) error {
	for _, name := range []string{"data", "run", "log"} {
		child, err := managedDir(root, name, name != "data" || createData, managedChild)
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
		switch name {
		case "data":
			err = checkContents(child, managedChild)
		case "run":
			err = checkContents(child, runEntry)
		case "log":
			if startup {
				err = checkContents(child, logEntry)
			}
		}
		releasePin(child)
		if err != nil {
			return err
		}
	}
	return nil
}

var errEntryGone = errors.New("entry disappeared before opening")

func entryGone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) ||
		errors.Is(err, windows.STATUS_NO_SUCH_FILE) || errors.Is(err, windows.STATUS_DELETE_PENDING)
}

func checkContents(root *os.Root, kind entryKind) error {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		if kind != logEntry {
			return folderFailure(root.Name(), err)
		}
		log.Warn().Err(err).Str("path", root.Name()).Msg("Could not list Alpamon log files.")
	}
	for _, entry := range entries {
		if err := checkListedEntry(root, entry, kind); err != nil {
			if kind != topEntry && kind != logEntry {
				return err
			}
			log.Warn().Err(err).Str("path", filepath.Join(root.Name(), entry.Name())).Msg("Could not verify optional Alpamon entry.")
		}
	}
	return nil
}

func checkListedEntry(root *os.Root, entry fs.DirEntry, kind entryKind) error {
	name := entry.Name()
	switch kind {
	case topEntry:
		if strings.EqualFold(name, "alpamon.conf") {
			return nil
		}
		if strings.EqualFold(filepath.Ext(name), ".conf") {
			return checkConfigFile(root, name)
		}
		if entry.IsDir() {
			return nil
		}
	case logEntry:
		if entry.IsDir() {
			child, err := managedDir(root, name, false, managedChild)
			if err != nil || child == nil {
				return err
			}
			defer releasePin(child)
			return checkContents(child, logEntry)
		}
	case managedChild:
		if strings.EqualFold(name, "identity") {
			return nil
		}
	}
	return checkFile(root, name, kind)
}

// CanCreateUpgradeState reports a working-directory installation with
// no marker directory. An inaccessible directory must still block updates.
func CanCreateUpgradeState() bool {
	if _, err := os.Lstat(DataDir()); !errors.Is(err, os.ErrNotExist) || CheckInstallationIdentity == nil {
		return false
	}
	path, err := CheckInstallationIdentity()
	return err == nil && path != ""
}

// PrepareUpgradeState creates a directory only when a verified update needs
// its marker. On abort, remove only the empty directory this attempt created.
func PrepareUpgradeState() (func(), error) {
	if !CanCreateUpgradeState() {
		return func() {}, nil
	}
	root, err := openConfigRoot(false)
	if err != nil || root == nil {
		return nil, FolderError(ConfigDir())
	}
	defer releasePin(root)
	data, err := openPrivate(root, "data", true, windows.FILE_CREATE, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return nil, folderFailure(DataDir(), err)
	}
	defer releasePin(data)
	created, err := data.Stat()
	if err != nil {
		return nil, err
	}
	return func() {
		if current, err := os.Lstat(data.Name()); err == nil && os.SameFile(created, current) {
			if err := os.Remove(data.Name()); err != nil {
				log.Warn().Err(err).Msg("Could not remove the empty update directory.")
			}
		}
	}, nil
}

// ConfigDirSecured checks permissions for a pinned upgrade. It may repair
// directory permissions or replace alpamon.conf to restore its permissions.
func ConfigDirSecured() bool {
	root, err := openConfigRoot(false)
	if err != nil || root == nil {
		return false
	}
	defer releasePin(root)
	for _, name := range []string{"data", "run"} {
		child, err := managedDir(root, name, false, managedChild)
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

// WriteManagedConfig handles only files directly in ConfigDir.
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

// RemoveLocalConfig deletes the configuration file without reading it.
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
