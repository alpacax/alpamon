//go:build linux

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPostremoveLocalSudoPolicy(t *testing.T) {
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "rm"), []byte("#!/bin/sh\necho \"$@\"\n"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "flock"), []byte("#!/bin/sh\necho \"$@\"\n"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "rmdir"), []byte("#!/bin/sh\necho rmdir \"$@\"\n"), 0700))
	script, err := os.ReadFile("postremove.sh")
	require.NoError(t, err)
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "postremove.sh")
	require.NoError(t, os.WriteFile(scriptPath, []byte(strings.ReplaceAll(string(script), "/var/lib/alpamon", dir)), 0600))
	for _, arg := range []string{"remove", "purge", "0", "upgrade", "1"} {
		t.Run(arg, func(t *testing.T) {
			cmd := exec.Command("/bin/sh", scriptPath, arg)
			cmd.Env = []string{"PATH=" + bin}
			output, err := cmd.CombinedOutput()
			require.NoError(t, err)
			marker := filepath.Join(dir, "local-sudo-blocked")
			switch arg {
			case "remove", "purge", "0":
				assert.Contains(t, string(output), marker)
				assert.Contains(t, string(output), filepath.Join(dir, "local-sudo-writer"))
			default:
				assert.NotContains(t, string(output), marker)
			}
		})
	}
	require.NoError(t, os.Remove(filepath.Join(bin, "flock")))
	cmd := exec.Command("/bin/sh", scriptPath, "purge")
	cmd.Env = []string{"PATH=" + bin}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err)
	assert.Contains(t, string(out), filepath.Join(dir, "local-sudo-blocked"))
	assert.Contains(t, string(out), "/etc/alpamon/alpamon.conf")
	assert.Contains(t, string(out), "flock unavailable")
	assert.Contains(t, string(out), "rmdir /run/alpamon-policy")
	assert.Contains(t, string(out), "/run/alpamon-policy/local-sudo-writer-retry")

	missingDir := filepath.Join(dir, "missing")
	require.NoError(t, os.WriteFile(scriptPath, []byte(strings.ReplaceAll(string(script), "/var/lib/alpamon", missingDir)), 0600))
	cmd = exec.Command("/bin/sh", scriptPath, "remove")
	cmd.Env = []string{"PATH=" + bin}
	out, err = cmd.CombinedOutput()
	require.NoError(t, err)
	assert.Contains(t, string(out), "/run/alpamon-policy/local-sudo-writer-retry")
}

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
			require.NoError(t, os.WriteFile(filepath.Join(root, "flock"), []byte("#!/bin/sh\necho \"$@\"\n"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(root, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0o700))
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "postremove.sh", tc.arg)
			cmd.Env = []string{"PATH=" + root, "TEST_ROOT=" + root}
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
