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

func TestWindowsInstallationProgramSwap(t *testing.T) {
	current := filepath.Join(t.TempDir(), "alpamon.exe")
	old, backup := current+".old", current+rollbackSuffix
	require.NoError(t, os.WriteFile(current, []byte("current"), 0600))
	require.NoError(t, os.WriteFile(old, []byte("previous"), 0600))
	require.NoError(t, os.WriteFile(backup, []byte("backup"), 0600))
	check := func(path, want string) {
		t.Helper()
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, want, string(data))
	}
	// An occupied destination prevents the second move.
	require.Error(t, swapPrograms(backup, current))
	check(current, "current")
	check(old, "previous")
	check(backup, "backup")
	_, err := os.Stat(current + ".new")
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, swapPrograms(old, current))
	check(current, "previous")
	check(old, "current")
	_, err = os.Stat(current + ".new")
	assert.ErrorIs(t, err, os.ErrNotExist)
}
