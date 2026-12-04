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

}
