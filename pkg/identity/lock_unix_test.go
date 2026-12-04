//go:build linux || darwin

package identity

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestNativeUnixInstallationLock(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.Chmod(root, 0o700))
	lock, err := acquireLock(root)
	require.NoError(t, err)
	peer, err := os.OpenFile(filepath.Join(root, "alpamon-identity.lock"), os.O_RDWR, 0)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, peer.Close()) })
	assert.ErrorIs(t, unix.Flock(int(peer.Fd()), unix.LOCK_EX|unix.LOCK_NB), unix.EWOULDBLOCK)
	require.NoError(t, lock.Close())
	assert.NoError(t, unix.Flock(int(peer.Fd()), unix.LOCK_EX|unix.LOCK_NB))
}

func TestInstallationPathChecksParentDirectories(t *testing.T) {
	other := t.TempDir()
	db := filepath.Join(other, "alpamon.db")
	require.NoError(t, os.WriteFile(db, nil, 0o600))
	parent := t.TempDir()
	require.NoError(t, os.Chmod(parent, 0o777))
	alias := filepath.Join(parent, "alpamon.db")
	require.NoError(t, os.Symlink(db, alias))

	_, err := OpenAt(t.Context(), alias)
	require.ErrorContains(t, err, "installation directory ancestor")
	entries, err := os.ReadDir(other)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "alpamon.db", entries[0].Name())
}
