package updater

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWindowsInstallationUpgradeGate(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	require.NoError(t, utils.SecureConfigDir())
	require.ErrorIs(t, WritePending(nil), ErrStateDirInsecure)
	_, err := os.Stat(utils.DataDir())
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, utils.EnsureDirectories())
	marker := binaryMarker(t, t.TempDir())
	marker.StartedAt, marker.Deadline = time.Unix(100, 0).UTC(), time.Unix(400, 0).UTC()
	require.NoError(t, WritePending(marker))
	require.NoError(t, utils.SecureConfigDir())
	require.NoError(t, os.Rename(utils.LogDir(), utils.LogDir()+".prior"))
	require.NoError(t, os.WriteFile(utils.LogDir(), nil, 0600))
	got, err := LoadPending()
	require.NoError(t, err)
	assert.Equal(t, marker, got)
	require.NoError(t, os.Rename(utils.DataDir(), utils.DataDir()+".prior"))
	require.NoError(t, os.WriteFile(utils.DataDir(), nil, 0600))
	_, err = LoadPending()
	assert.ErrorIs(t, err, ErrStateDirInsecure)
	assert.ErrorIs(t, WritePending(marker), ErrStateDirInsecure)
	assert.ErrorIs(t, ClearPending(), ErrStateDirInsecure)
}

func TestWindowsInstallationAbort(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	require.NoError(t, utils.SecureConfigDir())
	working := filepath.Join(t.TempDir(), "alpamon.db")
	previous := utils.CheckInstallationIdentity
	utils.CheckInstallationIdentity = func() (string, error) { return working, nil }
	t.Cleanup(func() { utils.CheckInstallationIdentity = previous })

	marker := binaryMarker(t, t.TempDir())
	marker.FromVersion, marker.ToVersion = "2.14.0", "2.14.1"
	for _, existing := range []bool{false, true} {
		if existing {
			require.NoError(t, utils.EnsureDirectories())
		}
		abort, err := BeginTransition(marker, noServiceManager{}, 0, time.Minute, time.Now())
		require.NoError(t, err)
		require.FileExists(t, MarkerPath())
		abort()
		if existing {
			assert.DirExists(t, utils.DataDir())
		} else {
			_, err = os.Lstat(utils.DataDir())
			assert.ErrorIs(t, err, os.ErrNotExist)
		}
	}
}

func TestWindowsInstallationBeforeUpdate(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	require.NoError(t, utils.EnsureDirectories())
	entry := utils.DataDir()
	require.NoError(t, os.Rename(entry, entry+".prior"))
	require.NoError(t, os.WriteFile(entry, nil, 0600))
	release := newFakeRelease(t)
	opts := Options{BaseURL: release.srv.URL, allowHTTP: true, binaryPath: filepath.Join(t.TempDir(), "alpamon.exe")}
	req := PinnedRequest{TargetVersion: "2.14.1", FromVersion: "2.14.0"}
	for _, err := range []error{
		SelfUpdate(t.Context(), "v2.14.1", opts),
		PinnedSelfUpdate(t.Context(), req, opts),
	} {
		require.ErrorContains(t, err, "Windows installation check failed before update")
		assert.ErrorContains(t, err, entry)
		assert.NotContains(t, err.Error(), "register")
	}
	assert.Zero(t, release.requests())
}

func TestWindowsInstallationRestore(t *testing.T) {
	current := filepath.Join(t.TempDir(), "alpamon.exe")
	old := current + ".old"
	require.NoError(t, os.WriteFile(current, []byte("current"), 0600))
	require.Error(t, restoreBinary(old, current))
	data, err := os.ReadFile(current)
	require.NoError(t, err)
	assert.Equal(t, "current", string(data))

	require.NoError(t, os.WriteFile(old, []byte("previous"), 0600))
	require.NoError(t, restoreBinary(old, current))
	data, err = os.ReadFile(current)
	require.NoError(t, err)
	assert.Equal(t, "previous", string(data))
	_, err = os.Lstat(old)
	assert.ErrorIs(t, err, os.ErrNotExist)
	data, err = os.ReadFile(current + ".failed")
	require.NoError(t, err)
	assert.Equal(t, "current", string(data))
}
