// Package testutil holds filesystem assertions and the WebSocket reconnect peer
// server shared by tests in more than one package. It lives under the repo-root
// internal/ tree so the Go compiler blocks imports from outside this module.
//
// This package must only be imported from *_test.go files.
package testutil

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// CanonicalTempDir returns a directory suitable for a transfer path. On
// Windows, TempDir can include an 8.3 alias for the runner's user directory.
func CanonicalTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return dir
}

// AssertGone fails unless path is absent, which os.Stat reports as
// os.ErrNotExist. assert.NoFileExists is the shorter spelling but it treats a
// directory at path, and any other Lstat error, as absence, so a test proving
// that a cleanup step ran would pass on a path that is still there.
func AssertGone(t *testing.T, path string, msgAndArgs ...any) {
	t.Helper()
	_, err := os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist, msgAndArgs...)
}
