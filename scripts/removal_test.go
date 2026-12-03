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

	"golang.org/x/sys/unix"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackageRemovalAuthState(t *testing.T) {
	for _, tc := range []struct {
		name, hook, arg                                                                                                                         string
		systemd, cleared, liveListener, livePID, liveMain, stopFails, beforeBind, noSocketTable, badSocket, reusedPID, unlockedListener, zombie bool
		initialActive, initialEnabled, timerState                                                                                               string
	}{
		{name: "elapsed timer", hook: "preremove.sh", arg: "remove", systemd: true, livePID: true, initialActive: "inactive", timerState: "elapsed"},
		{name: "waiting timer", hook: "preremove.sh", arg: "remove", systemd: true, livePID: true, initialActive: "inactive", timerState: "waiting"},
		{name: "reused zombie PID", hook: "postremove.sh", arg: "remove", reusedPID: true, zombie: true, cleared: true},
		{name: "reused PID before bind", hook: "postremove.sh", arg: "remove", reusedPID: true, beforeBind: true, cleared: true},
		{name: "active socket without lock", hook: "postremove.sh", arg: "remove", liveListener: true, unlockedListener: true},
		{name: "deb remove", hook: "preremove.sh", arg: "remove", systemd: true, cleared: true},
		{name: "remove without socket table", hook: "postremove.sh", arg: "remove", cleared: true, noSocketTable: true},
		{name: "restore running enabled service", hook: "preremove.sh", arg: "remove", systemd: true, livePID: true, initialActive: "active", initialEnabled: "enabled"},
		{name: "restore service after file check", hook: "preremove.sh", arg: "remove", systemd: true, badSocket: true, initialActive: "active", initialEnabled: "enabled"},
		{name: "restore running disabled service", hook: "preremove.sh", arg: "remove", systemd: true, livePID: true, initialActive: "active", initialEnabled: "disabled"},
		{name: "preserve stopped enabled service", hook: "preremove.sh", arg: "remove", systemd: true, livePID: true, initialActive: "inactive", initialEnabled: "enabled"},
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
			paths := []string{"/run/", root + "/run/", "/var/", root + "/var/", "/etc/", root + "/etc/", "/usr/lib", root + "/usr/lib", "/lib/systemd", root + "/lib/systemd"}
			if tc.noSocketTable {
				paths = append(paths, "/proc/net/unix", root+"/missing-kernel-file")
			}
			if tc.livePID || tc.reusedPID {
				paths = append(paths, "/proc/$agent_pid", root+"/proc/$agent_pid")
				proc := filepath.Join(root, "proc", strconv.Itoa(os.Getpid()))
				require.NoError(t, os.MkdirAll(proc, 0750))
				exe := "/usr/bin/alpamon (deleted)"
				if tc.reusedPID {
					exe = "/usr/bin/other"
				}
				if tc.zombie {
					require.NoError(t, os.WriteFile(filepath.Join(proc, "status"), []byte("State:\tZ (zombie)\n"), 0600))
				} else {
					require.NoError(t, os.Symlink(exe, filepath.Join(proc, "exe")))
				}
			}
			replace := strings.NewReplacer(paths...)
			for _, hook := range []string{"preremove.sh", "postremove.sh"} {
				script, err := os.ReadFile(hook)
				require.NoError(t, err)
				target := root + "/" + hook
				require.NoError(t, os.WriteFile(target, []byte(replace.Replace(string(script))), 0700))
			}
			require.NoError(t, os.Link(root+"/postremove.sh", root+"/usr/libexec/alpamon/remove-auth-state"))
			systemctl := `if [ "$1" = show ]; then
 [ "$#" = 4 ] || exit 1
 case "$3" in MainPID) echo MainPID=0 ;; ActiveState) echo ActiveState=inactive ;; LoadState) echo LoadState=loaded ;; esac
fi`
			if tc.liveMain {
				systemctl = "echo MainPID=123"
			}
			if tc.stopFails {
				systemctl = `case "$1:$3" in stop:*) exit 1 ;; show:ActiveState) echo ActiveState=inactive ;; show:LoadState) echo LoadState=loaded ;; esac`
			}
			if tc.initialActive != "" {
				for name, value := range map[string]string{"active": tc.initialActive, "enabled": tc.initialEnabled, "timer": tc.timerState} {
					require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(value+"\n"), 0600))
				}
				systemctl = strings.ReplaceAll(`state_dir=ROOT
case "$1:$2" in
    stop:alpamon-restart.timer) echo stopped > "$state_dir/timer" ;;
    start:alpamon-restart.timer) echo waiting > "$state_dir/timer" ;;
    stop:alpamon.service) echo inactive > "$state_dir/active" ;;
    start:alpamon.service) echo active > "$state_dir/active" ;;
    disable:alpamon.service) echo disabled > "$state_dir/enabled" ;;
    enable:alpamon.service) echo enabled > "$state_dir/enabled" ;;
    show:-p)
        case "$3:$4" in
            ActiveState:alpamon-restart.timer) read -r timer < "$state_dir/timer"; if [ -n "$timer" ]; then echo ActiveState=active; else echo ActiveState=inactive; fi ;;
            SubState:alpamon-restart.timer) read -r timer < "$state_dir/timer"; echo "SubState=$timer" ;;
            ActiveState:alpamon.service) read -r active < "$state_dir/active"; echo "ActiveState=$active" ;;
            ActiveState:*) echo ActiveState=inactive ;;
            MainPID:*) echo MainPID=0 ;;
            LoadState:*) echo LoadState=loaded ;;
        esac ;;
esac`, "ROOT", root)
			}
			if (tc.liveListener && !tc.unlockedListener) || (tc.livePID && !tc.beforeBind) {
				lock, err := os.Open(root + "/run/alpamon")
				require.NoError(t, err)
				t.Cleanup(func() { _ = lock.Close() })
				require.NoError(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			}
			if tc.livePID || tc.reusedPID {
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
			if tc.badSocket {
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.WriteFile(path, nil, 0600))
			}
			if tc.beforeBind {
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Remove(marker))
			}
			cmd := exec.Command("/bin/sh", root+"/"+tc.hook, tc.arg)
			cmd.Env = []string{"PATH=" + root + "/bin:/usr/bin:/bin"}
			output, err := cmd.CombinedOutput()
			if tc.liveListener || tc.livePID || tc.liveMain || tc.stopFails || tc.badSocket {
				require.Error(t, err)
			} else {
				require.NoError(t, err, string(output))
			}
			if tc.livePID && !tc.beforeBind || (tc.liveListener && !tc.unlockedListener) {
				assert.Contains(t, string(output), "stop its supervisor and retry")
			}
			if tc.initialActive != "" {
				for name, want := range map[string]string{"active": tc.initialActive, "enabled": tc.initialEnabled} {
					data, err := os.ReadFile(filepath.Join(root, name))
					require.NoError(t, err)
					assert.Equal(t, want, strings.TrimSpace(string(data)), name)
				}
			}
			if tc.timerState != "" {
				timer, err := os.ReadFile(root + "/timer")
				require.NoError(t, err)
				want := "stopped"
				if tc.timerState == "waiting" {
					want = "waiting"
				}
				assert.Equal(t, want, strings.TrimSpace(string(timer)))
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
