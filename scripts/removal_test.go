//go:build linux

package scripts

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackageRemovalAuthState(t *testing.T) {
	for _, tc := range []struct {
		name, hook, arg           string
		running, systemd, cleared bool
	}{
		{"deb remove", "preremove.sh", "remove", false, true, true},
		{"deb forced postrm", "postremove.sh", "remove", false, false, true},
		{"rpm erase", "postremove.sh", "0", false, false, true},
		{"detached agent alive", "preremove.sh", "0", true, false, false},
		{"rpm upgrade", "postremove.sh", "1", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Keep the socket name below sockaddr_un.sun_path and redirect every install path.
			root, err := os.MkdirTemp("", "alp-rm-")
			require.NoError(t, err)
			defer func() { _ = os.RemoveAll(root) }()
			for _, dir := range []string{"run/alpamon", "var/lib/alpamon", "usr/libexec/alpamon", "bin"} {
				require.NoError(t, os.MkdirAll(filepath.Join(root, dir), 0750))
			}
			if tc.systemd {
				require.NoError(t, os.MkdirAll(root+"/run/systemd/system", 0750))
			}
			replace := strings.NewReplacer("/run/", root+"/run/", "/var/", root+"/var/", "/etc/", root+"/etc/", "/usr/lib", root+"/usr/lib", "/lib/systemd", root+"/lib/systemd")
			for _, hook := range []string{"preremove.sh", "postremove.sh"} {
				script, err := os.ReadFile(hook)
				require.NoError(t, err)
				target := root + "/" + hook
				require.NoError(t, os.WriteFile(target, []byte(replace.Replace(string(script))), 0700))
			}
			require.NoError(t, os.Link(root+"/postremove.sh", root+"/usr/libexec/alpamon/remove-auth-state"))
			for name, body := range map[string]string{"systemctl": "exit 0", "pgrep": "exit 1", "stat": `if [ "$2" = %u ]; then echo 0; else exec /usr/bin/stat "$@"; fi`} {
				if tc.running && name == "pgrep" {
					body = "exit 0"
				}
				require.NoError(t, os.WriteFile(root+"/bin/"+name, []byte("#!/bin/sh\n"+body+"\n"), 0700))
			}
			marker := root + "/var/lib/alpamon/auth-initialized"
			pam := root + "/pam_alpamon.so"
			require.NoError(t, os.WriteFile(marker, nil, 0600))
			require.NoError(t, os.WriteFile(pam, nil, 0600))
			path := root + "/run/alpamon/auth.sock"
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
			require.NoError(t, err)
			ln.SetUnlinkOnClose(false)
			require.NoError(t, ln.Close())
			cmd := exec.Command("/bin/sh", root+"/"+tc.hook, tc.arg)
			cmd.Env = []string{"PATH=" + root + "/bin:/usr/bin:/bin"}
			output, err := cmd.CombinedOutput()
			if tc.running {
				require.Error(t, err)
			} else {
				require.NoError(t, err, string(output))
			}
			assert.FileExists(t, pam)
			for _, p := range []string{marker, path} {
				_, err = os.Lstat(p)
				if tc.cleared {
					assert.ErrorIs(t, err, os.ErrNotExist)
				} else {
					assert.NoError(t, err)
				}
			}
		})
	}
}
