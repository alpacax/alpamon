package db

import (
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpen_GivenDatabaseWithRows_WhenOpenedAgain_ThenTheRowsAreKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alpamon.db")
	first, err := Open(t.Context(), path)
	require.NoError(t, err, "a new file must be created and migrated")
	t.Cleanup(func() { _ = first.Close() }) // a failed require below must not leave the file open on Windows
	require.NoError(t, first.CPU.Create().SetUsage(1).SetTimestamp(time.Now()).Exec(t.Context()))
	require.NoError(t, first.Close())

	second, err := Open(t.Context(), path)

	require.NoError(t, err)
	t.Cleanup(func() { _ = second.Close() })
	count, err := second.CPU.Query().Count(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, count)
}

func TestOpen_GivenMissingDirectory_WhenOpened_ThenItReturnsAnError(t *testing.T) {
	client, err := Open(t.Context(), filepath.Join(t.TempDir(), "missing", "alpamon.db"))

	require.ErrorContains(t, err, "open database file")
	assert.Nil(t, client)
}

func TestOpen_GivenTableThatBlocksAMigration_WhenOpened_ThenItReturnsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alpamon.db")
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = raw.Exec("CREATE TABLE access_event_outbox (x TEXT)")
	require.NoError(t, err)
	require.NoError(t, raw.Close())

	client, err := Open(t.Context(), path)

	require.ErrorContains(t, err, "migrate database")
	assert.Nil(t, client)
}

func TestOpen_GivenNoFile_WhenOpened_ThenOtherUsersCannotReadIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not report Unix permission bits")
	}
	path := filepath.Join(t.TempDir(), "alpamon.db")

	client, err := Open(t.Context(), path)

	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Zero(t, info.Mode().Perm()&0o007)
}
