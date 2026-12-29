package dbtest

import (
	"path/filepath"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/alpacax/alpamon/v2/pkg/db/ent"
	"github.com/stretchr/testify/require"
)

// Open migrates the database at path, relative to the test's directory, and returns a client for it.
// The caller closes the client and removes the file.
func Open(t testing.TB, path string) *ent.Client {
	t.Helper()
	abs, err := filepath.Abs(path)
	require.NoError(t, err)
	client, err := db.Open(t.Context(), abs)
	require.NoError(t, err)
	return client
}
