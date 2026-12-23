//go:build !windows

package identity

import (
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An agent that needs no protection must start on a database that it can read
// but not migrate, as it did before the tables of protection were added.
func TestTheTablesOfProtectionAreOptional(t *testing.T) {
	const pathEnv, limitEnv = "ALPAMON_TEST_DATABASE", "ALPAMON_TEST_FILE_LIMIT"
	if path := os.Getenv(pathEnv); path != "" { // another process, as the agent is
		if os.Getenv(limitEnv) != "" {
			require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{}))
		}
		store, err := OpenAt(t.Context(), path)
		require.NoError(t, err)
		_, err = store.Binding(t.Context(), testServer)
		require.ErrorIs(t, err, ErrNotBound)
		client, err := store.Client()
		require.NoError(t, err)
		_, err = client.CPU.Query().Count(t.Context())
		require.NoError(t, err)
		accepted, err := db.NewDispatchJournal(client).AcceptCommand(t.Context(), "command", "connection")
		assert.Error(t, err, "a protected agent starts nothing without its tables")
		assert.False(t, accepted)
		return
	}

	for name, tc := range map[string]struct{ limit, lock string }{
		"nothing can be written":       {limit: "0"},
		"another process holds a lock": {lock: "BEGIN IMMEDIATE"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "alpamon.db")
			require.NoError(t, db.RunMigration(path, t.Context()))
			database, err := sql.Open("sqlite", path)
			require.NoError(t, err)
			t.Cleanup(func() { _ = database.Close() })
			_, err = database.Exec(`
				DROP TABLE identity_bindings; DROP TABLE command_journal; DROP TABLE control_receipts;
				DELETE FROM atlas_schema_revisions WHERE version > '20261204000000'; VACUUM`)
			require.NoError(t, err)
			if tc.lock != "" {
				conn, err := database.Conn(t.Context())
				require.NoError(t, err)
				t.Cleanup(func() { _ = conn.Close() })
				_, err = conn.ExecContext(t.Context(), tc.lock)
				require.NoError(t, err)
			}
			child := exec.Command(os.Args[0], "-test.run=^TestTheTablesOfProtectionAreOptional$", "-test.timeout=1m")
			child.Env = append(os.Environ(), pathEnv+"="+path, limitEnv+"="+tc.limit)
			output, err := child.CombinedOutput()
			require.NoError(t, err, "%s", output)
		})
	}
}
