package identity

import (
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
