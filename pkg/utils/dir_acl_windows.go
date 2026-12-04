package utils

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// protectedDirSDDL makes Administrators the owner and grants full control to
// SYSTEM and Administrators, inherited
// by every file and subdirectory, and blocks inheritance from %ProgramData%,
// whose default ACL lets local users create files.
const protectedDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// SecureConfigDir creates the alpamon directory under %ProgramData% (which
// holds the configuration, data, log and run directories) and restricts its
// ACL to SYSTEM and Administrators.
//
// Existing children keep their original ACEs until the ACL is applied to them.
// The identity store's separate owner-only ACL is verified in place.
func SecureConfigDir() error {
	configDirSecured.Store(false)
	dir := ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	installation, err := InstallationDataDir()
	if err != nil {
		return err
	}
	if err := restrictTreeACL(dir, filepath.Join(installation, "identity")); err != nil {
		return err
	}
	configDirSecured.Store(true)
	return nil
}

var configDirSecured atomic.Bool

// ConfigDirSecured reports whether SecureConfigDir has succeeded in this
// process. Upgrade state is neither written nor acted on until it has.
func ConfigDirSecured() bool { return configDirSecured.Load() }

func restrictTreeACL(root string, protectedPaths ...string) error {
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// Do not follow a link or junction out of the tree.
		if d.Type()&fs.ModeSymlink != 0 || d.Type()&fs.ModeIrregular != 0 {
			return fmt.Errorf("unexpected link %s in %s", path, root)
		}
		// The identity store sets a separate DACL on its directory and files.
		// Preserve an existing owner-only boundary during config ACL refresh.
		for _, protected := range protectedPaths {
			if strings.EqualFold(path, protected) {
				if !d.IsDir() {
					return fmt.Errorf("invalid protected identity directory %q", path)
				}
				if err := verifyProtectedInstallationACL(path); err != nil {
					return err
				}
				return filepath.SkipDir
			}
		}
		return restrictDirACL(path)
	})
}

func verifyProtectedInstallationACL(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	trusted, err := trustedACLOwner(sd)
	if err != nil {
		return err
	}
	if !trusted || !OwnerOnlyFileACL(sd) {
		return fmt.Errorf("invalid access control on protected identity directory %q", path)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			return fmt.Errorf("invalid entry in protected identity directory %q", path)
		}
		fileSD, err := windows.GetNamedSecurityInfo(filepath.Join(path, entry.Name()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		fileOwner, _, err := fileSD.Owner()
		if err != nil {
			return err
		}
		if !windows.EqualSid(owner, fileOwner) || !OwnerOnlyFileACL(fileSD) {
			return fmt.Errorf("invalid access control on protected identity file %q", entry.Name())
		}
	}
	return nil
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

// restrictDirACL sets the protected DACL on one file or directory.
func restrictDirACL(dir string) error {
	sd, err := windows.SecurityDescriptorFromString(protectedDirSDDL)
	if err != nil {
		return fmt.Errorf("parse directory ACL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read directory ACL: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read directory owner: %w", err)
	}
	// The owner too: an owner can always rewrite the ACL, so whoever created
	// an entry beforehand must not keep owning it.
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil); err != nil {
		return fmt.Errorf("restrict ACL on %s: %w", dir, err)
	}
	return nil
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
