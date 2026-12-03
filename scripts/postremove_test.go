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

func TestPostremoveLocalSudoPolicy(t *testing.T) {
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "rm"), []byte("#!/bin/dash\necho \"$@\"\n"), 0700))
	for _, arg := range []string{"remove", "purge", "0", "upgrade", "1"} {
		t.Run(arg, func(t *testing.T) {
			cmd := exec.Command("/bin/dash", "postremove.sh", arg)
			cmd.Env = []string{"PATH=" + bin}
			output, err := cmd.CombinedOutput()
			require.NoError(t, err)
			const marker = "/var/lib/alpamon/local-sudo-blocked"
			switch arg {
			case "remove", "purge", "0":
				assert.Contains(t, string(output), marker)
			default:
				assert.NotContains(t, string(output), marker)
			}
		})
	}
}
