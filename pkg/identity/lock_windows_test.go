package identity

import (
	"os"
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
