//go:build !windows

package runner

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lookupNobodyIDs resolves nobody independently of the code under test, skipping
// where the image ships no nobody account (opensuse/leap:15).
func lookupNobodyIDs(t *testing.T) (uint32, uint32) {
	t.Helper()
	usr, err := user.Lookup("nobody")
	if err != nil {
		t.Skipf("no nobody account on this system: %v", err)
	}
	uid, err := strconv.ParseUint(usr.Uid, 10, 32)
	require.NoError(t, err)
	gid, err := strconv.ParseUint(usr.Gid, 10, 32)
	require.NoError(t, err)
	return uint32(uid), uint32(gid)
}

func TestTunnelDaemonCredential_RootDemotesToNobodyWithoutSupplementaryGroups(t *testing.T) {
	wantUID, wantGID := lookupNobodyIDs(t)

	cred, err := tunnelDaemonCredential(true)

	require.NoError(t, err)
	require.NotNil(t, cred, "a root Alpamon must not start the tunnel daemon as root")
	assert.Equal(t, wantUID, cred.Uid)
	assert.Equal(t, wantGID, cred.Gid)
	assert.Nil(t, cred.Groups)
}

func TestTunnelDaemonCredential_RootFailsWithoutNobody(t *testing.T) {
	if _, err := user.Lookup("nobody"); err == nil {
		t.Skip("this system has a nobody account")
	}

	cred, err := tunnelDaemonCredential(true)

	assert.ErrorContains(t, err, "failed to lookup nobody user")
	assert.Nil(t, cred)
}

func TestTunnelDaemonCredential_NonRootKeepsCurrentUser(t *testing.T) {
	cred, err := tunnelDaemonCredential(false)

	require.NoError(t, err)
	assert.Nil(t, cred)
}

func TestParseUserCredentials(t *testing.T) {
	uid, gid := lookupNobodyIDs(t)
	cases := []struct {
		name    string
		uid     string
		gid     string
		wantUID uint32
		wantGID uint32
		wantErr string
	}{
		{"nobody", strconv.FormatUint(uint64(uid), 10), strconv.FormatUint(uint64(gid), 10), uid, gid, ""},
		{"macOS nobody past MaxInt32", "4294967294", "4294967294", 4294967294, 4294967294, ""},
		{"empty uid", "", "", 0, 0, "invalid uid"},
		{"negative uid", "-2", "0", 0, 0, "invalid uid"},
		{"uid past uint32 must not wrap to root", "4294967296", "0", 0, 0, "invalid uid"},
		{"non-numeric gid", "0", "abc", 0, 0, "invalid gid"},
		{"negative gid", "0", "-2", 0, 0, "invalid gid"},
		{"gid past uint32 must not wrap to root", "0", "4294967296", 0, 0, "invalid gid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uid, gid, err := parseUserCredentials(tc.uid, tc.gid)

			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantUID, uid)
			assert.Equal(t, tc.wantGID, gid)
		})
	}
}

func TestTunnelDaemonCredential_RootChildRunsAsNobodyWithoutSupplementaryGroups(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to switch the child's uid")
	}
	wantUID, wantGID := lookupNobodyIDs(t)
	cred, err := tunnelDaemonCredential(true)
	require.NoError(t, err)

	gotUID := runWithCredential(t, cred, "id", "-u")
	gotGID := runWithCredential(t, cred, "id", "-g")

	assert.Equal(t, strconv.FormatUint(uint64(wantUID), 10), gotUID)
	assert.Equal(t, strconv.FormatUint(uint64(wantGID), 10), gotGID)
	if runtime.GOOS == "linux" { // macOS id -G mixes in directory-service memberships, so only the kernel view is checked
		assert.Equal(t, "Groups:", runWithCredential(t, cred, "grep", "^Groups:", "/proc/self/status"))
	}
}

func TestTunnelDaemonCommand_CarriesTheDaemonCredential(t *testing.T) {
	uid, gid := lookupNobodyIDs(t)
	dir, err := ensureTunnelSocketDir(t.TempDir(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = dir.Close() })
	cases := []struct {
		name   string
		daemon *syscall.Credential
	}{
		{"root demotes to the daemon credential", &syscall.Credential{Uid: uid, Gid: gid}},
		{"non-root keeps the current user", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd, err := tunnelDaemonCommand("/usr/local/bin/alpamon", "t.sock", dir, tc.daemon)
			require.NoError(t, err)

			assert.Equal(t, []string{"/usr/local/bin/alpamon", "tunnel-daemon", "--socket-dir-fd", "--", "t.sock"}, cmd.Args)
			assert.Equal(t, []*os.File{dir}, cmd.ExtraFiles)
			require.NotNil(t, cmd.SysProcAttr)
			assert.Same(t, tc.daemon, cmd.SysProcAttr.Credential)
			assert.True(t, cmd.SysProcAttr.Setpgid)
		})
	}
}

func TestTunnelDaemonUsesInheritedDirectoryWhenRootOrNonRoot(t *testing.T) {
	const socketName = "relay.sock"
	if len(os.Args) == 4 && os.Args[2] == "--" && os.Args[3] == socketName {
		require.NoError(t, RunTunnelDaemonAt(socketName))
		return
	}

	base := makeWorkerTestDirectory(t)
	executable, err := os.Executable()
	require.NoError(t, err)
	var daemon *syscall.Credential
	if os.Geteuid() == 0 {
		uid, gid := lookupNobodyIDs(t)
		daemon = &syscall.Credential{Uid: uid, Gid: gid}
		executable = copyWorkerTestExecutable(t, base, executable)
	}
	runDir := filepath.Join(base, strings.Repeat("d", 120))
	dir, socketPath, tempDir, err := prepareTunnelSocket(runDir, socketName, daemon)
	require.NoError(t, err)
	t.Cleanup(func() { removeTunnelSocketTempDir(tempDir) })
	t.Cleanup(func() { _ = dir.Close() })
	assert.NotEmpty(t, tempDir)

	cmd := exec.CommandContext(t.Context(), executable, "-test.run=^"+t.Name()+"$", "--", socketName)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: daemon}
	cmd.ExtraFiles = []*os.File{dir}
	cmd.Env = []string{}
	cmd.Stderr = os.Stderr
	require.NoError(t, cmd.Start())

	tc := &TunnelClient{ctx: t.Context(), daemonCmd: cmd, daemonSocket: socketPath, daemonTempDir: tempDir}
	t.Cleanup(tc.stopTunnelRelay)
	require.NoError(t, tc.waitForDaemonReady())
	info, err := os.Stat(filepath.Dir(dir.Name()))
	require.NoError(t, err)
	assert.Zero(t, info.Mode().Perm()&0007)

	tc.stopTunnelRelay()
	_, err = os.Stat(tempDir)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestPrepareTunnelSocketRejectsAnOverlongSocketName(t *testing.T) {
	dir, _, _, err := prepareTunnelSocket(t.TempDir(), strings.Repeat("s", 120), nil)
	require.ErrorContains(t, err, "exceeding the Unix socket limit")
	assert.Nil(t, dir)
}

func TestTunnelDaemonEnvironment(t *testing.T) {
	t.Setenv("PLUGIN_KEY", "synthetic-value")
	t.Setenv("HTTP_PROXY", "http://review:synthetic-value@proxy.invalid")
	t.Setenv("HOME", "/agent")
	t.Setenv("LC_TIME", "C")
	current, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	require.NoError(t, err)
	nobodyUID, nobodyGID := lookupNobodyIDs(t)
	nobody, err := user.LookupId(strconv.FormatUint(uint64(nobodyUID), 10))
	require.NoError(t, err)
	dir, err := ensureTunnelSocketDir(t.TempDir(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = dir.Close() })
	for _, tc := range []struct {
		cred *syscall.Credential
		usr  *user.User
	}{
		{nil, current}, {&syscall.Credential{Uid: nobodyUID, Gid: nobodyGID}, nobody},
	} {
		cmd, err := tunnelDaemonCommand("/bin/sh", "unused.sock", dir, tc.cred)
		require.NoError(t, err)
		assert.Contains(t, cmd.Env, "HOME="+tc.usr.HomeDir)
		assert.Contains(t, cmd.Env, "USER="+tc.usr.Username)
		assert.Contains(t, cmd.Env, "LOGNAME="+tc.usr.Username)
		assert.Contains(t, cmd.Env, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
		for _, entry := range cmd.Env {
			key, _, _ := strings.Cut(entry, "=")
			assert.True(t, key == "HOME" || key == "USER" || key == "LOGNAME" || key == "PATH" || key == "LANG" || strings.HasPrefix(key, "LC_"), "unexpected variable %s", key)
		}
		if tc.cred == nil {
			cmd.Args = []string{"/bin/sh", "-c", `printf '%s|%s|%s' "$USER" "$LC_TIME" "$PLUGIN_KEY"`}
			output, err := cmd.Output()
			require.NoError(t, err)
			assert.Equal(t, current.Username+"|C|", string(output))
		}
	}
}
