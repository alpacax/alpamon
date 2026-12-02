package authstate

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListenerRegistrationLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.sock")
	mark := filepath.Join(dir, marker)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	for range 2 {
		_, err := os.Lstat(mark)
		require.ErrorIs(t, err, os.ErrNotExist)
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		require.NoError(t, err)
		ln.SetUnlinkOnClose(false)
		require.NoError(t, arm(dir, uid, gid))
		require.NoError(t, arm(dir, uid, gid))
		info, err := os.Stat(mark)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0600), info.Mode())
		require.Error(t, clear(dir, path))
		require.NoError(t, ln.Close())
		require.NoError(t, clear(dir, path))
		_, err = os.Lstat(path)
		require.ErrorIs(t, err, os.ErrNotExist)
	}
}

func TestArmRejectsUnsafeMarker(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Symlink("elsewhere", filepath.Join(dir, marker)))
	require.Error(t, arm(dir, uint32(os.Geteuid()), uint32(os.Getegid())))
	_, err := os.Stat(filepath.Join(dir, "elsewhere"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}
