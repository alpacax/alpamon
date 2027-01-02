package updater

import (
	"os"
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
