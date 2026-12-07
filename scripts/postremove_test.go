//go:build linux

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPostremoveKeepsInstallationStateUntilFinalRemoval(t *testing.T) {
	const data = "/var/lib/alpamon"
	files := []string{
		data + "/alpamon.db",
		data + "/alpamon.db-journal",
		data + "/alpamon.db-wal",
		data + "/alpamon.db-shm",
		data + "/alpamon-identity.lock",
		data + "/identity/test.material",
	}
	for _, tc := range []struct {
		arg    string
		remove bool
	}{
		{"purge", true}, {"0", true}, {"upgrade", false}, {"1", false}, {"remove", false},
	} {
		t.Run(tc.arg, func(t *testing.T) {
			root := t.TempDir()
			for _, path := range files {
				path = filepath.Join(root, path)
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
				require.NoError(t, os.WriteFile(path, nil, 0o600))
			}
			require.NoError(t, os.WriteFile(filepath.Join(root, "rm"), []byte(`#!/bin/sh
case "$1:$#" in -f:2|-rf:2) ;; *) exit 2 ;; esac
exec /bin/rm "$1" -- "$TEST_ROOT$2"
`), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(root, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0o700))
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "postremove.sh", tc.arg)
			cmd.Env = append(os.Environ(), "PATH="+root, "TEST_ROOT="+root)
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", output)
			for _, path := range files {
				if tc.remove {
					_, err := os.Lstat(filepath.Join(root, path))
					assert.ErrorIs(t, err, os.ErrNotExist)
				} else {
					assert.FileExists(t, filepath.Join(root, path))
				}
			}
			if tc.remove {
				_, err := os.Lstat(filepath.Join(root, data, "identity"))
				assert.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
}
