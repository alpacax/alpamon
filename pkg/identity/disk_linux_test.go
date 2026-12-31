package identity

import (
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestAFailedIdentityMigrationNeverStopsAnUnboundInstallation opens the database of
// an earlier version in a process that cannot write to it.
func TestAFailedIdentityMigrationNeverStopsAnUnboundInstallation(t *testing.T) {
	if path := os.Getenv("TEST_UNWRITABLE_DB"); path != "" {
		if text := os.Getenv("TEST_FILE_LIMIT"); text != "" {
			limit, err := strconv.ParseUint(text, 10, 64)
			require.NoError(t, err)
			require.NoError(t, unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: limit, Max: limit}))
		}
		store, err := OpenAt(t.Context(), path)
		require.NoError(t, err)
		_, err = store.Binding(t.Context(), uuid.NewString())
		require.ErrorIs(t, err, ErrNotBound)
		_, found, err := store.PendingHandoff(t.Context(), uuid.NewString())
		require.NoError(t, err)
		assert.False(t, found)
		client, err := store.Client()
		require.NoError(t, err)
		_, err = client.CPU.Query().Count(t.Context())
		require.NoError(t, err, "the other tables still work")
		_, err = db.NewDispatchJournal(client).AcceptCommand("command", "connection")
		require.Error(t, err, "a protected agent starts nothing without its tables")
		require.NoError(t, store.Close())
		return
	}

	files, err := filepath.Glob("../db/migration/*.sql")
	require.NoError(t, err)
	tried := 0
	for i, file := range files {
		version, description, _ := strings.Cut(strings.TrimSuffix(filepath.Base(file), ".sql"), "_")
		if version < "20261204000000" {
			continue // older than protection, whose tables are the only ones since
		}
		tried++
		for name, blocked := range map[string]struct {
			limit  func(size int64) string
			locked bool
		}{
			"nothing can be written": {limit: func(int64) string { return "0" }},
			"the disk is full":       {limit: func(size int64) string { return strconv.FormatInt(size, 10) }},
			"locked":                 {limit: func(int64) string { return "" }, locked: true},
		} {
			t.Run(description+"/"+name, func(t *testing.T) {
				t.Parallel() // a locked database holds each write up for seconds
				path := filepath.Join(t.TempDir(), "alpamon.db")
				database, err := sql.Open("sqlite", path)
				require.NoError(t, err)
				database.SetMaxOpenConns(1)
				defer func() { require.NoError(t, database.Close()) }()
				_, err = database.Exec(`CREATE TABLE atlas_schema_revisions (version TEXT NOT NULL PRIMARY KEY, description TEXT NOT NULL,
					type INTEGER NOT NULL DEFAULT 2, applied INTEGER NOT NULL DEFAULT 0, total INTEGER NOT NULL DEFAULT 0,
					executed_at DATETIME NOT NULL, execution_time INTEGER NOT NULL, error TEXT NULL, error_stmt TEXT NULL,
					hash TEXT NOT NULL DEFAULT '', partial_hashes TEXT NULL, operator_version TEXT NOT NULL)`)
				require.NoError(t, err)
				for _, earlier := range files[:i] {
					content, err := os.ReadFile(earlier)
					require.NoError(t, err)
					_, err = database.Exec(string(content))
					require.NoError(t, err)
					applied, about, _ := strings.Cut(strings.TrimSuffix(filepath.Base(earlier), ".sql"), "_")
					_, err = database.Exec("INSERT INTO atlas_schema_revisions VALUES (?, ?, 2, 1, 1, '2026-01-01T00:00:00Z', 1, NULL, NULL, '', NULL, 'alpamon')", applied, about)
					require.NoError(t, err)
				}
				require.NoError(t, os.Chmod(path, 0o600))
				if blocked.locked {
					_, err = database.Exec("BEGIN IMMEDIATE")
					require.NoError(t, err)
				}
				info, err := os.Stat(path)
				require.NoError(t, err)
				cmd := exec.Command(os.Args[0], "-test.run=^TestAFailedIdentityMigrationNeverStopsAnUnboundInstallation$", "-test.v")
				cmd.Env = append(os.Environ(), "TEST_UNWRITABLE_DB="+path, "TEST_FILE_LIMIT="+blocked.limit(info.Size()))
				output, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", output)
				require.Contains(t, string(output), "Failed to apply migration: "+filepath.Base(file), "the write has to fail")
				if strings.Contains(description, "identity") {
					assert.Contains(t, string(output), "runs without them")
				}
				if blocked.locked {
					_, err = database.Exec("ROLLBACK")
					require.NoError(t, err)
				}
				// The next start with room for it applies the migration.
				store, err := OpenAt(t.Context(), path)
				require.NoError(t, err)
				require.NoError(t, store.Close())
				var applied int
				require.NoError(t, database.QueryRow("SELECT count(*) FROM atlas_schema_revisions WHERE version = ? AND applied", version).Scan(&applied))
				assert.Equal(t, 1, applied)
			})
		}
	}
	assert.GreaterOrEqual(t, tried, 3)
}
