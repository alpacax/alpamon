package identity

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDarwinInstallationAncestorACL(t *testing.T) {
	for _, tc := range []struct {
		permission string
		wantError  bool
	}{
		{permission: "read"},
		{permission: "write", wantError: true},
	} {
		t.Run(tc.permission, func(t *testing.T) {
			ancestor := t.TempDir()
			root := filepath.Join(ancestor, "data")
			require.NoError(t, os.Mkdir(root, 0o700))
			cmd := exec.CommandContext(t.Context(), "/bin/chmod", "+a", "everyone allow "+tc.permission, ancestor)
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", output)

			store, err := OpenAt(t.Context(), filepath.Join(root, "alpamon.db"))
			if store != nil {
				t.Cleanup(func() { assert.NoError(t, store.Close()) })
			}
			if tc.wantError {
				assert.ErrorContains(t, err, "unsafe extended ACL")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestDarwinProtectedFileRejectsExtendedACL(t *testing.T) {
	files, err := openProtectedFiles(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, files.Close()) })
	const name = "protected.test"
	require.NoError(t, writeProtected(files, name, []byte("test")))

	cmd := exec.CommandContext(t.Context(), "/bin/chmod", "+a", "everyone allow read", filepath.Join(files.Name(), name))
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)
	_, err = readProtected(files, name, 8)
	assert.ErrorContains(t, err, "unsafe extended ACL")
}
