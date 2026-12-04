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
