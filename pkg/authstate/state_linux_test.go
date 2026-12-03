package authstate

import (
	"golang.org/x/sys/unix"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListenerRegistrationLifecycle(t *testing.T) {
	dir := t.TempDir()
	tree, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tree.Close() })
	path := filepath.Join(dir, "auth.sock")
	mark := filepath.Join(dir, marker)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	for range 2 {
		_, err := os.Lstat(mark)
		require.ErrorIs(t, err, os.ErrNotExist)
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		require.NoError(t, err)
		ln.SetUnlinkOnClose(false)
		require.NoError(t, ArmDirectory(dir, uid, gid))
		require.NoError(t, ArmDirectory(dir, uid, gid))
		info, err := os.Stat(mark)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0600), info.Mode())
		require.Error(t, clear(tree, ".", "."))
		require.NoError(t, ln.Close())
		require.NoError(t, clear(tree, ".", "."))
		_, err = os.Lstat(path)
		require.ErrorIs(t, err, os.ErrNotExist)
	}
}

func TestArmRejectsUnsafeMarker(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Symlink("elsewhere", filepath.Join(dir, marker)))
	require.Error(t, ArmDirectory(dir, uint32(os.Geteuid()), uint32(os.Getegid())))
	_, err := os.Stat(filepath.Join(dir, "elsewhere"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestClearWhileListenerIsBeingReplaced(t *testing.T) {
	dir := t.TempDir()
	tree, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tree.Close() })
	path := filepath.Join(dir, "auth.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	require.NoError(t, err)
	ln.SetUnlinkOnClose(false)
	require.NoError(t, ln.Close())
	require.NoError(t, ArmDirectory(dir, uint32(os.Geteuid()), uint32(os.Getegid())))
	d, err := os.Open(dir)
	require.NoError(t, err)
	defer func() { _ = d.Close() }()
	require.NoError(t, unix.Flock(int(d.Fd()), unix.LOCK_EX))
	require.ErrorIs(t, clear(tree, ".", "."), unix.EWOULDBLOCK)
	_, err = os.Lstat(path)
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(dir, marker))
}

func TestClearUnderRejectsExternalDirectory(t *testing.T) {
	for _, link := range []string{"var", "run"} {
		t.Run(link, func(t *testing.T) {
			root := t.TempDir()
			outside := t.TempDir()
			require.NoError(t, os.Symlink(outside, filepath.Join(root, link)))
			state := filepath.Join(root, "var/lib/alpamon")
			runtime := filepath.Join(root, "run/alpamon")
			require.NoError(t, os.MkdirAll(state, 0750))
			require.NoError(t, os.MkdirAll(runtime, 0750))
			require.NoError(t, os.WriteFile(filepath.Join(state, marker), nil, 0600))
			path := filepath.Join(runtime, "auth.sock")
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
			require.NoError(t, err)
			ln.SetUnlinkOnClose(false)
			require.NoError(t, ln.Close())
			require.Error(t, ClearUnder(root))
			assert.FileExists(t, filepath.Join(state, marker))
			_, err = os.Lstat(path)
			require.NoError(t, err)
		})
	}
}
