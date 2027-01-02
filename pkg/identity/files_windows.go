package identity

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/alpacax/alpamon/v2/pkg/utils"
	"golang.org/x/sys/windows"
)

func ownerSecurity(directory bool) (*windows.SecurityAttributes, error) {
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := owner.User.Sid.String()
	flags := ""
	if directory {
		flags = "OICI"
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;" + flags + ";FA;;;" + sid + ")")
	if err != nil {
		return nil, err
	}
	security := &windows.SecurityAttributes{SecurityDescriptor: sd}
	security.Length = uint32(unsafe.Sizeof(*security))
	return security, nil
}

func createProtectedDir(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	security, err := ownerSecurity(true)
	if err != nil {
		return err
	}
	err = windows.CreateDirectory(name, security)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return os.ErrExist
	}
	return err
}

func createProtectedFile(root *os.Root, name string) (*os.File, error) {
	fullPath := filepath.Join(root.Name(), name)
	path, err := windows.UTF16PtrFromString(fullPath)
	if err != nil {
		return nil, err
	}
	security, err := ownerSecurity(false)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(path, windows.GENERIC_WRITE, 0, security, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), fullPath), nil
}

// CheckPermissions checks existing identity entries without taking the store
// lock, creating files or reading key material.
func CheckPermissions(root string) error {
	path := filepath.Join(root, materialDirName)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	files, err := openExistingFiles(path)
	if err != nil {
		return err
	}
	defer func() { _ = files.Close() }()
	entries, err := fs.ReadDir(files.FS(), ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		info, err := files.Lstat(entry.Name())
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errCorruptStore
		}
		file, err := files.Open(entry.Name())
		if err != nil {
			return err
		}
		if err := errors.Join(checkProtected(file, info, false), file.Close()); err != nil {
			return err
		}
	}
	return nil
}

func checkProtected(file *os.File, before os.FileInfo, directory bool) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, info) || info.IsDir() != directory {
		return errCorruptStore
	}
	handle := windows.Handle(file.Fd())
	var attributes windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &attributes); err != nil {
		return err
	}
	if attributes.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (!directory && attributes.NumberOfLinks != 1) {
		return errCorruptStore
	}
	return checkOwnerSecurity(handle, file.Name())
}

func checkOwnerSecurity(handle windows.Handle, path string) error {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if !windows.EqualSid(user.User.Sid, owner) {
		return fmt.Errorf("%w: %q", errProtectedOwnerMismatch, path)
	}
	if !utils.OwnerOnlyFileACL(sd) {
		return fmt.Errorf("%w: permissions on %s have changed. %s", errCorruptStore, filepath.Clean(path), identityRecovery(sd, owner, path))
	}
	return nil
}

func identityRecovery(sd *windows.SECURITY_DESCRIPTOR, owner *windows.SID, path string) string {
	const fallback = "Have an administrator restore the original owner-only permissions before restarting Alpamon."
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return fallback
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 2 {
		return fallback
	}
	var extra *windows.SID
	var found bool
	for i := uint32(0); i < 2; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fallback
		}
		const fullControl = 0x1f01ff
		const inherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
		if flags := ace.Header.AceFlags; ace.Mask != fullControl || flags != 0 && flags != inherit {
			return fallback
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if windows.EqualSid(owner, sid) {
			found = true
		} else {
			extra = sid
		}
	}
	if !found || extra == nil {
		return fallback
	}
	return fmt.Sprintf("%s If you received the extra grant, run this command in administrator PowerShell.\nicacls.exe '%s' /remove:g '*%s' /L", fallback, strings.ReplaceAll(filepath.Clean(path), "'", "''"), extra.String())
}

func commitProtectedFile(root *os.Root, tmp, name string) error {
	source, err := windows.UTF16PtrFromString(filepath.Join(root.Name(), tmp))
	if err != nil {
		return err
	}
	destination, err := windows.UTF16PtrFromString(filepath.Join(root.Name(), name))
	if err != nil {
		return err
	}
	return windows.MoveFileEx(source, destination, windows.MOVEFILE_WRITE_THROUGH)
}
