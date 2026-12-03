//go:build linux

package scripts

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackageRemovalAuthState(t *testing.T) {
	for _, tc := range []struct {
		name, hook, arg                                                          string
		systemd, cleared, liveListener, livePID, liveMain, stopFails, beforeBind bool
	}{
		{name: "deb remove", hook: "preremove.sh", arg: "remove", systemd: true, cleared: true},
		{name: "deb forced postrm", hook: "postremove.sh", arg: "remove", cleared: true},
		{name: "rpm erase", hook: "postremove.sh", arg: "0", cleared: true},
		{name: "live detached PID", hook: "preremove.sh", arg: "0", livePID: true},
		{name: "prerm before bind", hook: "preremove.sh", arg: "remove", livePID: true, beforeBind: true},
		{name: "postrm before bind", hook: "postremove.sh", arg: "remove", livePID: true, beforeBind: true},
		{name: "live MainPID", hook: "postremove.sh", arg: "remove", systemd: true, liveMain: true},
		{name: "live listener without PID file", hook: "postremove.sh", arg: "remove", liveListener: true},
		{name: "failed service stop", hook: "preremove.sh", arg: "remove", systemd: true, stopFails: true},
		{name: "rpm upgrade", hook: "postremove.sh", arg: "1", systemd: true},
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
			systemctl := `if [ "$1" = show ]; then [ "$#" = 4 ] || exit 1; echo "MainPID=0"; fi`
			if tc.liveMain {
				systemctl = "echo MainPID=123"
			}
			if tc.stopFails {
				systemctl = `if [ "$1" = stop ]; then exit 1; fi; echo LoadState=loaded`
			}
			if tc.livePID {
				require.NoError(t, os.WriteFile(root+"/run/alpamon.pid", []byte(strconv.Itoa(os.Getpid())), 0600))
			}
			for name, body := range map[string]string{"systemctl": systemctl, "pgrep": "exit 0", "stat": `if [ "$2" = %u ]; then echo 0; else exec /usr/bin/stat "$@"; fi`} {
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
			if tc.liveListener {
				t.Cleanup(func() { _ = ln.Close() })
			} else {
				require.NoError(t, ln.Close())
			}
			if tc.beforeBind {
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Remove(marker))
			}
			cmd := exec.Command("/bin/sh", root+"/"+tc.hook, tc.arg)
			cmd.Env = []string{"PATH=" + root + "/bin:/usr/bin:/bin"}
			output, err := cmd.CombinedOutput()
			if tc.liveListener || tc.livePID || tc.liveMain || tc.stopFails {
				require.Error(t, err)
			} else {
				require.NoError(t, err, string(output))
			}
			assert.FileExists(t, pam)
			for _, p := range []string{marker, path} {
				_, err = os.Lstat(p)
				if tc.cleared || tc.beforeBind {
					assert.ErrorIs(t, err, os.ErrNotExist)
				} else {
					assert.NoError(t, err)
				}
			}
		})
	}
}
