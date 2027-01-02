package identity

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestNativeWindowsInstallationLock(t *testing.T) {
	root := t.TempDir()
	lock, err := acquireLock(root)
	require.NoError(t, err)
	peer, err := os.OpenFile(filepath.Join(root, "alpamon-identity.lock"), os.O_RDWR, 0)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, peer.Close()) })
	var offset windows.Overlapped
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
	assert.ErrorIs(t, windows.LockFileEx(windows.Handle(peer.Fd()), flags, 0, 1, 0, &offset), windows.ERROR_LOCK_VIOLATION)
	require.NoError(t, lock.Close())
	assert.NoError(t, windows.LockFileEx(windows.Handle(peer.Fd()), flags, 0, 1, 0, &offset))
}

func TestWindowsInstallationRejectsUntrustedDatabaseWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alpamon.db")
	store, err := OpenAt(t.Context(), path)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;GW;;;BU)")
	require.NoError(t, err)
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))

	_, err = OpenAt(t.Context(), path)
	assert.ErrorContains(t, err, "grants write access outside its trusted accounts")
}

func TestWindowsInstallationThroughRestrictedAncestor(t *testing.T) {
	ancestor := filepath.Join(t.TempDir(), "ancestor")
	installation := filepath.Join(ancestor, "installation")
	require.NoError(t, os.MkdirAll(installation, 0o700))

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	sid := user.User.Sid.String()
	fullAccess, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + sid + ")")
	require.NoError(t, err)
	fullDACL, _, err := fullAccess.DACL()
	require.NoError(t, err)
	const daclInfo = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	// Keep the installation directory's access independent of its ancestor.
	require.NoError(t, windows.SetNamedSecurityInfo(installation, windows.SE_FILE_OBJECT, daclInfo, nil, nil, fullDACL, nil))

	name, err := windows.UTF16PtrFromString(ancestor)
	require.NoError(t, err)
	const sharing = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	// Keep the directory readable through this handle while applying and restoring its ACL.
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.WRITE_DAC, sharing, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, daclInfo, nil, nil, fullDACL, nil))
		assert.NoError(t, windows.CloseHandle(handle))
	})

	const access = windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	// Owner Rights replaces the implicit rights of the owner for this fixture.
	restricted, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;;0x%x;;;%s)(A;;0x%x;;;OW)", access, sid, access))
	require.NoError(t, err)
	restrictedDACL, _, err := restricted.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, daclInfo, nil, nil, restrictedDACL, nil))

	securityHandle, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		sharing, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err == nil {
		require.NoError(t, windows.CloseHandle(securityHandle))
	}
	require.ErrorIs(t, err, windows.ERROR_ACCESS_DENIED)

	store, err := OpenAt(t.Context(), filepath.Join(installation, "alpamon.db"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })

	installationName, err := windows.UTF16PtrFromString(installation)
	require.NoError(t, err)
	deleteHandle, err := windows.CreateFile(installationName, windows.DELETE, sharing, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err == nil {
		require.NoError(t, windows.CloseHandle(deleteHandle))
	}
	assert.ErrorIs(t, err, windows.ERROR_SHARING_VIOLATION)
}

func TestWindowsInstallationRejectsJunctionAncestor(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "target", "installation"), 0o700))
	cmd := exec.CommandContext(t.Context(), "cmd.exe", "/d", "/c", "mklink", "/j", "alias", "target")
	cmd.Dir = root
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)

	_, err = OpenAt(t.Context(), filepath.Join(root, "alias", "installation", "alpamon.db"))
	require.ErrorContains(t, err, "unsafe installation directory")
	_, err = os.Stat(filepath.Join(root, "target", "installation", "alpamon.db"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestWindowsInstallationRecoveryMessage(t *testing.T) {
	for _, tc := range []struct {
		name, acl string
		command   bool
	}{
		{"Explicit", "D:P(A;;FA;;;SY)(A;;FA;;;BA)", true},
		{"Directory", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true},
		{"ChildrenOnly", "D:P(A;OICIIO;FA;;;SY)(A;;FA;;;BA)", false},
		{"ReadOnly", "D:P(A;;FR;;;SY)(A;;FA;;;BA)", false},
		{"AdditionalRead", "D:P(A;;FA;;;SY)(A;;FR;;;BA)", false},
		{"AdditionalChildren", "D:P(A;OICI;FA;;;SY)(A;OICIIO;FA;;;BA)", false},
		{"Inherited", "D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)", false},
		{"Unprotected", "D:(A;;FA;;;SY)(A;;FA;;;BA)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString("O:SY" + tc.acl)
			require.NoError(t, err)
			owner, _, err := sd.Owner()
			require.NoError(t, err)
			message := identityRecovery(sd, owner, "identity")
			if tc.command {
				assert.Contains(t, message, "/remove:g '*S-1-5-32-544'")
			} else {
				assert.Contains(t, message, "restore the original owner-only permissions")
				assert.NotContains(t, message, "icacls.exe")
			}
		})
	}
}
