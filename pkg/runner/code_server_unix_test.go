//go:build !windows

package runner

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodeServerSysProcAttr_CarriesTheResolvedCredential(t *testing.T) {
	cred := &syscall.Credential{Uid: 501, Gid: 20}
	shared := &syscall.SysProcAttr{Credential: cred}

	attr := codeServerSysProcAttr(shared)

	assert.Same(t, cred, attr.Credential)
	assert.True(t, attr.Setpgid)
	assert.NotSame(t, shared, attr)
	assert.False(t, shared.Setpgid, "the manager's shared SysProcAttr must stay untouched")
}

func TestCodeServerSysProcAttr_NilKeepsTheCurrentUser(t *testing.T) {
	attr := codeServerSysProcAttr(nil)

	assert.Nil(t, attr.Credential)
	assert.True(t, attr.Setpgid)
}

// makeOpenTree builds a tree whose modes let group and other write, like the macOS release tarball.
func makeOpenTree(t *testing.T) (root, dir, file, link string) {
	t.Helper()
	root = filepath.Join(t.TempDir(), "code-server")
	dir = filepath.Join(root, "bin")
	file = filepath.Join(dir, "code-server")
	link = filepath.Join(root, "current")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(file, nil, 0644))
	require.NoError(t, os.Symlink(file, link))
	require.NoError(t, os.Chmod(file, 0777))
	require.NoError(t, os.Chmod(dir, 0777))
	require.NoError(t, os.Chmod(root, 0775))
	return root, dir, file, link
}

func TestSecureCodeServerTree_DropsGroupAndOtherWrite(t *testing.T) {
	root, dir, file, link := makeOpenTree(t)

	err := secureCodeServerTree(root, os.Getuid(), os.Getgid())

	require.NoError(t, err)
	for path, want := range map[string]os.FileMode{root: 0755, dir: 0755, file: 0755} {
		fi, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, want, fi.Mode().Perm(), path)
	}
	fi, err := os.Lstat(link)
	require.NoError(t, err)
	assert.Equal(t, os.ModeSymlink, fi.Mode().Type())
}

func TestSecureCodeServerTree_GivesTheTreeToRootWhenRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown to another uid needs root")
	}
	root, dir, file, link := makeOpenTree(t)
	for _, p := range []string{root, dir, file, link} {
		require.NoError(t, os.Lchown(p, 501, 20)) // the owner macOS tar restores from the archive
	}

	err := secureCodeServerTree(root, 0, 0)

	require.NoError(t, err)
	for _, p := range []string{root, dir, file, link} {
		assert.Equal(t, [2]uint32{0, 0}, lstatOwner(t, p), p)
	}
}

func lstatOwner(t *testing.T, path string) [2]uint32 {
	t.Helper()
	fi, err := os.Lstat(path)
	require.NoError(t, err)
	st, ok := fi.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	return [2]uint32{st.Uid, st.Gid}
}

func ownersOfTempDirs() []uint32 {
	return []uint32{0, uint32(os.Geteuid())} // the temp dir chain mixes root and the test user
}

func TestVerifyOwnedPath_AcceptsATreeOnlyTheOwnersCanChange(t *testing.T) {
	root, _, file, _ := makeOpenTree(t)
	require.NoError(t, secureCodeServerTree(root, os.Getuid(), os.Getgid()))

	err := verifyOwnedPath(file, ownersOfTempDirs()...)

	assert.NoError(t, err)
}

func TestVerifyOwnedPath_RefusesAGroupWritableParent(t *testing.T) {
	root, dir, file, _ := makeOpenTree(t)
	require.NoError(t, secureCodeServerTree(root, os.Getuid(), os.Getgid()))
	require.NoError(t, os.Chmod(dir, 0775))

	err := verifyOwnedPath(file, ownersOfTempDirs()...)

	assert.ErrorContains(t, err, "writable by group or other")
}

func TestVerifyOwnedPath_RefusesADirOwnedByAnotherAccount(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root owns the temp files, so they are not foreign")
	}
	root, _, file, _ := makeOpenTree(t)
	require.NoError(t, secureCodeServerTree(root, os.Getuid(), os.Getgid()))

	err := verifyOwnedPath(file, 0)

	assert.ErrorContains(t, err, "which is not allowed")
}

func TestVerifyOwnedPath_RefusesAFileOwnedByAnotherAccountWhenRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown to another uid needs root")
	}
	root, _, file, _ := makeOpenTree(t)
	require.NoError(t, secureCodeServerTree(root, 0, 0))
	require.NoError(t, os.Lchown(file, 501, 20)) // only the file leaves root, so the dir chain passes

	err := verifyOwnedPath(file, ownersOfTempDirs()...)

	assert.ErrorContains(t, err, "owned by uid 501")
}

func TestVerifyOwnedPath_ChecksTheSymlinkTarget(t *testing.T) {
	root, dir, _, link := makeOpenTree(t)
	require.NoError(t, secureCodeServerTree(root, os.Getuid(), os.Getgid()))
	require.NoError(t, os.Chmod(dir, 0777)) // the link's own dir stays safe; its target's does not

	err := verifyOwnedPath(link, ownersOfTempDirs()...)

	assert.ErrorContains(t, err, "writable by group or other")
}

func TestLockCodeServerPrefix_CreatesAnOwnerOnlyDir(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "opt", "alpamon", "code-server") // /opt is missing on some Macs

	oldMask := syscall.Umask(0077) // the parent must still let demoted users through
	err := lockCodeServerPrefix(prefix, os.Getuid(), os.Getgid())
	syscall.Umask(oldMask)

	require.NoError(t, err)
	fi, err := os.Stat(prefix)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0700), fi.Mode().Perm())
	for _, dir := range []string{filepath.Dir(prefix), filepath.Dir(filepath.Dir(prefix))} {
		fi, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0755), fi.Mode().Perm(), dir)
	}
}

func TestLockCodeServerPrefix_ClosesAnExistingInstall(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "code-server")
	require.NoError(t, os.Mkdir(prefix, 0755))

	err := lockCodeServerPrefix(prefix, os.Getuid(), os.Getgid())

	require.NoError(t, err)
	fi, err := os.Stat(prefix)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0700), fi.Mode().Perm())
}

func TestLockCodeServerPrefix_RefusesASymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	require.NoError(t, os.Mkdir(target, 0755))
	prefix := filepath.Join(dir, "code-server")
	require.NoError(t, os.Symlink(target, prefix))

	err := lockCodeServerPrefix(prefix, os.Getuid(), os.Getgid())

	assert.ErrorContains(t, err, "is not a directory")
	fi, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0755), fi.Mode().Perm())
}

func TestLockCodeServerPrefix_GivesThePrefixToRootWhenRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown to another uid needs root")
	}
	prefix := filepath.Join(t.TempDir(), "code-server")
	require.NoError(t, os.Mkdir(prefix, 0755))
	require.NoError(t, os.Lchown(prefix, 501, 20))

	err := lockCodeServerPrefix(prefix, 0, 0)

	require.NoError(t, err)
	assert.Equal(t, [2]uint32{0, 0}, lstatOwner(t, prefix))
}

func TestInstallRootOwnedCodeServer_InstallsBehindAClosedPrefixAndOpensItAfter(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "code-server")
	bin := filepath.Join(prefix, "bin", "code-server")
	var modeDuringInstall os.FileMode
	install := func() error {
		fi, err := os.Stat(prefix)
		if err != nil {
			return err
		}
		modeDuringInstall = fi.Mode().Perm()
		if err := os.MkdirAll(filepath.Dir(bin), 0777); err != nil {
			return err
		}
		if err := os.WriteFile(bin, nil, 0777); err != nil {
			return err
		}
		return os.Chmod(bin, 0777) // what an archive may carry past the umask
	}

	err := installRootOwnedCodeServer(prefix, os.Getuid(), os.Getgid(), install)

	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0700), modeDuringInstall)
	fi, err := os.Stat(prefix)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0755), fi.Mode().Perm())
	fi, err = os.Stat(bin)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0755), fi.Mode().Perm())
}

func TestInstallRootOwnedCodeServer_RemovesThePrefixWhenTheInstallFails(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "code-server")
	install := func() error {
		if err := os.MkdirAll(filepath.Join(prefix, "lib"), 0755); err != nil {
			return err
		}
		return errors.New("install script failed")
	}

	err := installRootOwnedCodeServer(prefix, os.Getuid(), os.Getgid(), install)

	assert.ErrorContains(t, err, "install script failed")
	_, statErr := os.Stat(prefix)
	assert.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestLockCodeServerPrefix_RefusesAGroupWritableParent(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "alpamon")
	require.NoError(t, os.Mkdir(parent, 0755))
	require.NoError(t, os.Chmod(parent, 0775))
	prefix := filepath.Join(parent, "code-server")

	err := lockCodeServerPrefix(prefix, os.Getuid(), os.Getgid())

	assert.ErrorContains(t, err, "writable by group or other")
	_, statErr := os.Stat(prefix)
	assert.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestManagedEditorReleasePermissions(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned install directory")
	}
	// Use a directory on the same trust boundary as the production install.
	parent, err := os.MkdirTemp("/opt", "alpamon-editor-test-")
	if err != nil {
		t.Skipf("no writable install location: %v", err)
	}
	defer func() { _ = os.RemoveAll(parent) }()
	require.NoError(t, os.Chmod(parent, 0755))
	release := filepath.Join(parent, "release")
	require.NoError(t, prepareEditorReleaseParent(release))
	require.NoError(t, verifyEditorRelease(release))
	nested := filepath.Join(release, "lib")
	require.NoError(t, os.Mkdir(nested, 0755))
	require.NoError(t, os.Chmod(nested, os.ModeSticky|0777))
	require.ErrorContains(t, verifyEditorRelease(release), "only by root")
	stage := filepath.Join(parent, "stage")
	bin := filepath.Join(stage, "bin")
	require.NoError(t, prepareEditorReleaseParent(bin))
	writeEditorRuntimeFixture(t, stage)
	require.Error(t, checkEditorRelease(stage))
	require.NoError(t, publishEditorRelease(stage, release, true))
	require.NoError(t, checkEditorRelease(release))
	require.NoError(t, os.Remove(filepath.Join(release, "lib", "node")))
	assert.ErrorIs(t, checkEditorRelease(release), os.ErrNotExist)
	require.NoError(t, os.MkdirAll(nested, 0755))
	require.NoError(t, os.Chmod(nested, 0777))
	assert.ErrorContains(t, checkEditorRelease(release), "only by root")
	require.NoError(t, os.Chmod(nested, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(nested, "node"), nil, 0755))
	require.NoError(t, checkEditorRelease(release))
	require.NoError(t, os.Remove(filepath.Join(release, editorReleaseMarker)))
	assert.ErrorIs(t, checkEditorRelease(release), os.ErrNotExist)
}

func usePinnedEditorFixture(t *testing.T, script string) string {
	t.Helper()
	prefix := t.TempDir()
	release := filepath.Join(prefix, "v"+editorReleaseVersion)
	writeEditorRuntimeFixture(t, release)
	require.NoError(t, os.WriteFile(filepath.Join(release, "bin", "code-server"), []byte(script), 0755))
	location, tar, pids := editorInstallLocation, tarBinaries, editorProcessIDs
	editorInstallLocation = func() (string, bool, error) { return prefix, false, nil }
	tarBinaries = nil
	editorProcessIDs = func() ([]int32, error) { return nil, nil }
	t.Cleanup(func() { editorInstallLocation, tarBinaries, editorProcessIDs = location, tar, pids })
	return prefix
}

func TestLookupCodeServerPathIgnoresPATHAndUserBin(t *testing.T) {
	home, bin, prefix := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", bin)
	for _, dir := range []string{bin, filepath.Join(home, ".local", "bin"), filepath.Join(prefix, "bin")} {
		require.NoError(t, os.MkdirAll(dir, 0755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "code-server"), nil, 0755))
	}

	path, err := lookupCodeServerPath(prefix, false)

	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.Empty(t, path)
}

func TestEnsureCodeServerInstalledRemovesOnlyStaleVersionDirectories(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	stale := filepath.Join(prefix, "v4.146.0")
	target := t.TempDir()
	link := filepath.Join(prefix, "v4.145.0")
	kept := []string{"v" + editorReleaseVersion, "release-stage", "bin", "lib", "v4.146", "v4.146.0-extra"}
	for _, name := range kept {
		require.NoError(t, os.MkdirAll(filepath.Join(prefix, name), 0755))
	}
	require.NoError(t, os.Mkdir(stale, 0755))
	interrupted := filepath.Join(prefix, editorReleaseRemovingPrefix+"v4.143.0")
	require.NoError(t, os.Mkdir(interrupted, 0755))
	require.NoError(t, os.Symlink(target, link))
	versionFile := filepath.Join(prefix, "v4.144.0")
	require.NoError(t, os.WriteFile(versionFile, nil, 0644))

	err := ensureCodeServerInstalled(t.Context())

	require.NoError(t, err)
	for _, removed := range []string{stale, filepath.Join(prefix, editorReleaseRemovingPrefix+"v4.146.0"), interrupted} {
		_, err = os.Lstat(removed)
		assert.ErrorIs(t, err, os.ErrNotExist)
	}
	for _, name := range kept {
		assert.DirExists(t, filepath.Join(prefix, name))
	}
	got, err := os.Readlink(link)
	require.NoError(t, err)
	assert.Equal(t, target, got)
	assert.DirExists(t, target)
	assert.FileExists(t, versionFile)
}

// startEditorReleaseProcess runs a copy of the test binary as release's lib/node until stop is called.
func startEditorReleaseProcess(t *testing.T, release string) (pid int32, stop func()) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(release, "lib"), 0755))
	bin := filepath.Join(release, "lib", "node")
	exe, err := os.Executable()
	require.NoError(t, err)
	binary, err := os.ReadFile(exe)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(bin, binary, 0755))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	cmd := exec.CommandContext(ctx, bin, "-test.run=^TestEditorReleaseProcessHelper$")
	cmd.Env = append(cmd.Environ(), "ALPAMON_EDITOR_RELEASE_HELPER=1")
	input, err := cmd.StdinPipe()
	require.NoError(t, err)
	output, err := cmd.StdoutPipe()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = input.Close()
		if cmd.Process != nil && cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
		cancel()
	})
	require.NoError(t, cmd.Start())
	var ready [1]byte
	_, err = io.ReadFull(output, ready[:])
	require.NoError(t, err)
	require.Equal(t, byte(1), ready[0])
	return int32(cmd.Process.Pid), func() {
		require.NoError(t, input.Close())
		require.NoError(t, cmd.Wait())
	}
}

func TestEnsureCodeServerInstalledKeepsRunningReleaseUntilProcessExits(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	link := filepath.Join(t.TempDir(), "prefix")
	require.NoError(t, os.Symlink(prefix, link))
	editorInstallLocation = func() (string, bool, error) { return link, false, nil }
	running := filepath.Join(prefix, "v4.14.01")
	other := filepath.Join(prefix, "v4.14.0")
	require.NoError(t, os.Mkdir(other, 0755))
	pid, stop := startEditorReleaseProcess(t, running)
	pids := []int32{pid}
	editorProcessIDs = func() ([]int32, error) { return pids, nil }

	require.NoError(t, ensureCodeServerInstalled(t.Context()))

	assert.FileExists(t, filepath.Join(running, "lib", "node"))
	_, err := os.Lstat(other)
	assert.ErrorIs(t, err, os.ErrNotExist)
	stop()
	pids = nil

	require.NoError(t, ensureCodeServerInstalled(t.Context()))

	_, err = os.Lstat(running)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestRemoveStaleEditorReleasesKeepsReleaseStartedAfterFirstLook(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	stale := filepath.Join(prefix, "v4.146.0")
	require.NoError(t, os.Mkdir(stale, 0755))
	var pids []int32
	editorProcessIDs = func() ([]int32, error) {
		seen := pids
		if pids == nil {
			pid, _ := startEditorReleaseProcess(t, stale)
			pids = []int32{pid}
		}
		return seen, nil
	}

	err := removeStaleEditorReleases(prefix, false)

	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(stale, "lib", "node"))
	_, err = os.Lstat(filepath.Join(prefix, editorReleaseRemovingPrefix+"v4.146.0"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestRemoveStaleEditorReleasesRestoresReleaseWhenSecondLookFails(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	stale := filepath.Join(prefix, "v4.146.0")
	require.NoError(t, os.Mkdir(stale, 0755))
	unavailable := errors.New("process list unavailable")
	looks := 0
	editorProcessIDs = func() ([]int32, error) {
		if looks++; looks > 1 {
			return nil, unavailable
		}
		return nil, nil
	}

	err := removeStaleEditorReleases(prefix, false)

	assert.ErrorIs(t, err, unavailable)
	assert.DirExists(t, stale)
}

func TestRemoveStaleEditorReleasesKeepsAllWhenRootCannotInspectAProcess(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		t.Skip("needs a Linux process this account cannot inspect")
	}
	prefix := usePinnedEditorFixture(t, "")
	stale := filepath.Join(prefix, "v4.146.0")
	require.NoError(t, os.Mkdir(stale, 0755))
	editorProcessIDs = func() ([]int32, error) { return []int32{1}, nil }

	err := removeStaleEditorReleases(prefix, true)

	assert.ErrorIs(t, err, os.ErrPermission)
	assert.DirExists(t, stale)
}

func TestEditorReleaseProcessHelper(t *testing.T) {
	if os.Getenv("ALPAMON_EDITOR_RELEASE_HELPER") != "1" {
		return
	}
	_, err := os.Stdout.Write([]byte{1})
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, os.Stdin)
	require.NoError(t, err)
}

func TestCodeServerKeepsInheritedUmask(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	output := filepath.Join(home, "umask")
	usePinnedEditorFixture(t, "#!/bin/sh\numask > umask\n")

	want, err := exec.CommandContext(t.Context(), "/bin/sh", "-c", "umask").Output()
	require.NoError(t, err)
	userDataDir, err := setupUserDataDir(t.Context(), home, "", "")
	require.NoError(t, err)
	socketDir := filepath.Join(home, "sockets", "session")
	m := &CodeServerManager{homeDir: home, socketPath: filepath.Join(socketDir, "editor.sock")}
	require.NoError(t, prepareEditorSocketDir(m))
	t.Cleanup(func() { _ = m.socketRoot.Close() })

	cmd, err := startCodeServerProcess(t.Context(), m, userDataDir)
	require.NoError(t, err)
	require.NoError(t, cmd.Wait())
	got, err := os.ReadFile(output)
	require.NoError(t, err)
	assert.Equal(t, strings.TrimSpace(string(want)), strings.TrimSpace(string(got)))
	for _, dir := range []string{socketDir, userDataDir} {
		info, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0700), info.Mode().Perm(), dir)
	}
}
