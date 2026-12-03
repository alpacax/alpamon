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

func TestClearHostDirectoriesThroughAbsoluteLinks(t *testing.T) {
	host, err := os.OpenRoot("/")
	require.NoError(t, err)
	t.Cleanup(func() { _ = host.Close() })
	dir := t.TempDir()
	for _, name := range []string{"var", "run"} {
		target := filepath.Join(dir, "real-"+name)
		require.NoError(t, os.Mkdir(target, 0750))
		require.NoError(t, os.Symlink(target, filepath.Join(dir, name)))
	}
	state := filepath.Join(dir, "var/lib/alpamon")
	runtime := filepath.Join(dir, "run/alpamon")
	require.NoError(t, os.MkdirAll(state, 0750))
	require.NoError(t, ArmDirectory(state, uint32(os.Geteuid()), uint32(os.Getegid())))
	stateRel, err := filepath.Rel("/", state)
	require.NoError(t, err)
	runRel, err := filepath.Rel("/", runtime)
	require.NoError(t, err)
	require.NoError(t, clear(host, stateRel, runRel))
	_, err = os.Stat(filepath.Join(state, marker))
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.DirExists(t, runtime)

	require.NoError(t, os.WriteFile(filepath.Join(state, marker), nil, 0600))
	socket := filepath.Join(runtime, "auth.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: socket})
	require.NoError(t, err)
	listener.SetUnlinkOnClose(false)
	require.NoError(t, listener.Close())
	require.NoError(t, clear(host, stateRel, runRel))
	_, err = os.Lstat(socket)
	assert.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Lstat(filepath.Join(state, marker))
	assert.ErrorIs(t, err, os.ErrNotExist)

}

func TestClearHostRejectsFinalDirectoryLink(t *testing.T) {
	host, err := os.OpenRoot("/")
	require.NoError(t, err)
	defer func() { _ = host.Close() }()
	for _, link := range []string{"state", "runtime"} {
		t.Run(link, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "target")
			require.NoError(t, os.Mkdir(target, 0750))
			for _, name := range []string{"state", "runtime"} {
				path := filepath.Join(dir, name)
				if name == link {
					require.NoError(t, os.Symlink(target, path))
				} else {
					require.NoError(t, os.Mkdir(path, 0750))
				}
			}
			state := filepath.Join(dir, "state")
			runtime := filepath.Join(dir, "runtime")
			require.NoError(t, os.WriteFile(filepath.Join(state, marker), nil, 0600))
			stateRel, err := filepath.Rel("/", state)
			require.NoError(t, err)
			runRel, err := filepath.Rel("/", runtime)
			require.NoError(t, err)
			require.Error(t, clear(host, stateRel, runRel))
			assert.FileExists(t, filepath.Join(state, marker))
		})
	}
}
