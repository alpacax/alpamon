//go:build !windows

package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/process"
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
	require.ErrorContains(t, publishEditorRelease(stage, release, true), "was not installed by Alpamon")
	require.NoError(t, os.RemoveAll(release))
	require.NoError(t, os.Remove(filepath.Join(stage, editorReleaseMarker)))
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

func writeRunnableRelease(t *testing.T, prefix, name, node string) string {
	t.Helper()
	release := filepath.Join(prefix, name)
	writeEditorRuntimeFixture(t, release)
	require.NoError(t, os.WriteFile(filepath.Join(release, "lib", "node"), []byte(node), 0755))
	return release
}

// useHostCodeServer leaves one code-server on PATH and hides any other this machine has.
func useHostCodeServer(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	path := filepath.Join(bin, "code-server")
	require.NoError(t, os.WriteFile(path, nil, 0755))
	hideHostCodeServers(t)
	t.Setenv("PATH", bin)
	return path
}

func hideHostCodeServers(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir())
	saved := codeServerPaths
	codeServerPaths = nil
	t.Cleanup(func() { codeServerPaths = saved })
}

func usePinnedEditorFixture(t *testing.T, script string) string {
	t.Helper()
	hideHostCodeServers(t)
	prefix := t.TempDir()
	release := writeRunnableRelease(t, prefix, "v"+editorReleaseVersion, "#!/bin/sh\n")
	require.NoError(t, os.WriteFile(filepath.Join(release, "bin", "code-server"), []byte(script), 0755))
	location, tar, pids := editorInstallLocation, tarBinaries, editorProcessIDs
	editorInstallLocation = func() (string, bool, error) { return prefix, false, nil }
	tarBinaries = nil
	editorProcessIDs = func() ([]int32, error) { return nil, nil }
	t.Cleanup(func() { editorInstallLocation, tarBinaries, editorProcessIDs = location, tar, pids })
	setEditorInstallFailedAt(time.Time{})
	return prefix
}

// triedCodeServers lists what a start tries when none of it works.
func triedCodeServers(ctx context.Context, prefix string) (paths []string, errs []error) {
	m := &CodeServerManager{ctx: ctx}
	for cs, err := range m.codeServers(prefix, false) {
		if err != nil {
			errs = append(errs, err)
			continue
		}
		paths = append(paths, cs.path)
	}
	return paths, errs
}

func TestCodeServersAreTriedPinnedThenEarlierThenHost(t *testing.T) {
	if runtime.GOOS == "darwin" && os.Getuid() == 0 {
		t.Skip("a root macOS host only runs code-server from its own install")
	}
	prefix := usePinnedEditorFixture(t, "")
	host := useHostCodeServer(t)
	for _, name := range []string{"v4.146.0", "removing-v4.148.0"} {
		writeRunnableRelease(t, prefix, name, "#!/bin/sh\n")
	}
	moved := writeRunnableRelease(t, t.TempDir(), "v4.99.0", "#!/bin/sh\n") // to another volume, by the user
	require.NoError(t, os.Symlink(moved, filepath.Join(prefix, "v4.99.0")))
	require.NoError(t, os.Mkdir(filepath.Join(prefix, "v4.149.0"), 0755)) // incomplete
	pinned := releaseCodeServer(pinnedEditorRelease(prefix))
	earlier := []string{filepath.Join(prefix, "v4.146.0", "bin", "code-server"), filepath.Join(prefix, "v4.99.0", "bin", "code-server"), host}

	paths, errs := triedCodeServers(t.Context(), prefix)

	assert.Empty(t, errs)
	assert.Equal(t, append([]string{pinned}, earlier...), paths)

	require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix))) // and it cannot be installed here
	assert.False(t, isCodeServerInstalled())

	paths, errs = triedCodeServers(t.Context(), prefix)

	assert.Equal(t, earlier, paths)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "code-server installation failed")
}

func TestInstallComesBeforeTheLookupOfHostCodeServers(t *testing.T) {
	if runtime.GOOS == "darwin" && os.Getuid() == 0 {
		t.Skip("a root macOS host only runs code-server from its own install")
	}
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("another session installs: %t", shared), func(t *testing.T) {
			prefix := usePinnedEditorFixture(t, "")
			require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))
			earlier := releaseCodeServer(writeRunnableRelease(t, prefix, "v4.146.0", "#!/bin/sh\n"))
			want := []string{"", earlier} // the failed install has no path
			if shared {
				want = []string{earlier, ""}
				install := runEditorInstall(t)
				timer := time.AfterFunc(100*time.Millisecond, func() { install.finish(errors.New("download failed")) })
				defer timer.Stop()
			}
			later := filepath.Join(t.TempDir(), "code-server")
			require.NoError(t, os.WriteFile(later, nil, 0755))
			m := &CodeServerManager{ctx: t.Context()}
			var paths []string

			for cs, err := range m.codeServers(prefix, false) {
				if err != nil {
					t.Setenv("PATH", filepath.Dir(later)) // seen only by a lookup after the install
				}
				paths = append(paths, cs.path)
			}

			assert.Equal(t, append(want, later), paths)
		})
	}
}

func TestFailedInstallWaitsBeforeTheNextOneWhileAnEarlierReleaseWorks(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))
	earlier := releaseCodeServer(writeRunnableRelease(t, prefix, "v4.146.0", "#!/bin/sh\n"))
	m := &CodeServerManager{ctx: t.Context()}
	untilStarted := func(works bool) (tried []string) {
		for cs := range m.codeServers(prefix, false) {
			tried = append(tried, cs.path) // a failed install has no path
			if works && cs.path != "" {
				break
			}
		}
		return tried
	}

	assert.Equal(t, []string{"", earlier}, untilStarted(true))
	assert.Equal(t, []string{earlier}, untilStarted(true), "the install must not be tried again yet")
	assert.Equal(t, []string{earlier, ""}, untilStarted(false), "nothing else works, so it is worth another try")
	setEditorInstallFailedAt(time.Now().Add(-editorInstallPause))
	assert.Equal(t, []string{"", earlier}, untilStarted(true))
}

func TestFirstStatusSaysInstallingOnlyWhenAnInstallComesFirst(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))
	writeRunnableRelease(t, prefix, "v4.146.0", "#!/bin/sh\n")
	firstStatus := func() CodeServerStatus {
		m := &CodeServerManager{ctx: t.Context(), status: CodeServerStatusIdle}
		m.startOnce.Do(func() {}) // only the status matters here
		m.StartAsync()
		status, _ := m.Status()
		return status
	}

	assert.Equal(t, CodeServerStatusInstalling, firstStatus())
	setEditorInstallFailedAt(time.Now())
	assert.Equal(t, CodeServerStatusStarting, firstStatus())
}

func TestInstallThatEverySessionLeftIsNotAFailedOne(t *testing.T) {
	usePinnedEditorFixture(t, "")
	install := runEditorInstall(t)

	install.leave()
	install.finish(context.Canceled)

	assert.False(t, editorInstallPaused())
}

func TestInstallChecksTheDirectoryAndTheSpaceBeforeItDownloads(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a root agent only installs under a directory that root owns")
	}
	const both = editorReleaseSpace + editorArchiveSpace
	for name, tc := range map[string]struct {
		readOnly, otherDisk bool
		install, archive    uint64
		want                string
	}{
		"install directory is read-only":       {readOnly: true, install: both, archive: both, want: "permission denied"},
		"no room for both on one disk":         {install: both - 1, archive: both - 1, want: "899MB available, 900MB required"},
		"enough room on one disk":              {install: both, archive: both},
		"no room for the release on its disk":  {otherDisk: true, install: editorReleaseSpace - 1, archive: both, want: "674MB available, 675MB required"},
		"no room for the archive on its disk":  {otherDisk: true, install: both, archive: editorArchiveSpace - 1, want: "224MB available, 225MB required"},
		"enough room for each on its own disk": {otherDisk: true, install: editorReleaseSpace, archive: editorArchiveSpace},
		"free space is unknown":                {},
	} {
		t.Run(name, func(t *testing.T) {
			prefix, archives := t.TempDir(), t.TempDir()
			t.Setenv("TMPDIR", archives)
			usage, same, transport := editorDiskUsage, editorSameFileSystem, editorDownloadTransport
			t.Cleanup(func() { editorDiskUsage, editorSameFileSystem, editorDownloadTransport = usage, same, transport })
			if tc.otherDisk {
				editorSameFileSystem = func(string, string) bool { return false }
			}
			editorDiskUsage = func(dir string) (*disk.UsageStat, error) {
				if tc.install == 0 {
					return nil, errors.New("not supported")
				}
				if dir == archives {
					return &disk.UsageStat{Free: tc.archive}, nil
				}
				return &disk.UsageStat{Free: tc.install}, nil
			}
			downloads := 0
			editorDownloadTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
				downloads++
				return nil, errors.New("no network")
			})
			if tc.readOnly {
				require.NoError(t, os.Chmod(prefix, 0500))
			}

			err := installCodeServer(t.Context(), prefix, false)

			if tc.want == "" {
				assert.ErrorContains(t, err, "no network")
				assert.Equal(t, 1, downloads)
			} else {
				assert.ErrorContains(t, err, tc.want)
				assert.Zero(t, downloads)
			}
			for _, dir := range []string{prefix, archives} {
				left, err := os.ReadDir(dir)
				require.NoError(t, err)
				assert.Empty(t, left)
			}
		})
	}
}

func TestEditorLogNamesTheCodeServerThatStarted(t *testing.T) {
	for name, version := range map[string]string{"v4.146.0": "v4.146.0", "": "of unknown version"} {
		t.Run(version, func(t *testing.T) {
			m, script := newEditorTestManager(t)
			prefix := usePinnedEditorFixture(t, "")
			require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))
			path := filepath.Join(t.TempDir(), "code-server")
			if name == "" {
				codeServerPaths = []string{path}
			} else {
				path = releaseCodeServer(writeRunnableRelease(t, prefix, name, "#!/bin/sh\n"))
			}
			require.NoError(t, os.WriteFile(path, []byte(script), 0755))
			logs := captureLogsSync(t)

			require.NoError(t, m.doStart())
			require.NoError(t, m.Stop()) // nothing may log once the test puts the logger back

			assert.Contains(t, logs.String(), `"message":"code-server `+version+" started for user "+m.username+" from "+path+" (Alpamon pins v"+editorReleaseVersion+`)."`)
		})
	}
}

func TestHostCodeServersAreLookedUpOnlyWhenTheirTurnComes(t *testing.T) {
	if runtime.GOOS == "darwin" && os.Getuid() == 0 {
		t.Skip("a root macOS host only runs code-server from its own install")
	}
	prefix := usePinnedEditorFixture(t, "")
	later := filepath.Join(t.TempDir(), "code-server")
	require.NoError(t, os.WriteFile(later, nil, 0755))
	m := &CodeServerManager{ctx: t.Context()}
	var paths []string

	for cs, err := range m.codeServers(prefix, false) {
		require.NoError(t, err)
		paths = append(paths, cs.path)
		t.Setenv("PATH", filepath.Dir(later)) // seen only by a lookup that has not happened yet
	}

	assert.Equal(t, []string{releaseCodeServer(pinnedEditorRelease(prefix)), later}, paths)
}

func TestSameFileSystem(t *testing.T) {
	dir := t.TempDir()

	assert.True(t, sameFileSystem(dir, filepath.Dir(dir)))
	assert.False(t, sameFileSystem(dir, "/dev"))
	assert.True(t, sameFileSystem(dir, filepath.Join(dir, "missing")))
}

func TestResolveFallbackPath(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	file := filepath.Join(dir, "lib", "code-server")
	require.NoError(t, os.Mkdir(filepath.Dir(file), 0755))
	require.NoError(t, os.WriteFile(file, nil, 0755))
	link := filepath.Join(dir, "code-server")
	require.NoError(t, os.Symlink(file, link))
	m := &CodeServerManager{}

	resolved, err := resolveFallbackPath(m, link)

	require.NoError(t, err)
	assert.Equal(t, file, resolved)

	_, err = resolveFallbackPath(m, filepath.Join(dir, "missing"))
	assert.ErrorIs(t, err, os.ErrNotExist)

	if os.Geteuid() == 0 {
		require.NoError(t, os.Lchown(file, 501, 20))
		m.procAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 501}}
		_, err = resolveFallbackPath(m, link)
		require.NoError(t, err)
	}
	m.procAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 502}}
	_, err = resolveFallbackPath(m, link)
	assert.ErrorContains(t, err, "which is not allowed")
}

func TestFallbackFromAnAlpamonReleaseResolvesThePath(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("a root macOS host only runs code-server from its own install")
	}
	for name, tc := range map[string]struct{ isRoot, managed, resolves bool }{
		"root agent, Alpamon installed a release": {isRoot: true, managed: true, resolves: true},
		"root agent, only the host's own":         {isRoot: true},
		"non-root agent":                          {managed: true},
	} {
		t.Run(name, func(t *testing.T) {
			prefix := usePinnedEditorFixture(t, "")
			require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))
			if tc.managed {
				release := filepath.Join(prefix, "v4.146.0") // incomplete, so the host's own is next
				require.NoError(t, os.Mkdir(release, 0755))
				markEditorRelease(t, release)
			}
			dir := t.TempDir()
			var links, files []string
			for _, mode := range []os.FileMode{0775, 0755} {
				file := filepath.Join(dir, fmt.Sprintf("lib-%o", mode), "code-server")
				require.NoError(t, os.Mkdir(filepath.Dir(file), 0755))
				require.NoError(t, os.WriteFile(file, nil, 0755))
				require.NoError(t, os.Chmod(filepath.Dir(file), mode))
				link := filepath.Join(t.TempDir(), "code-server")
				require.NoError(t, os.Symlink(file, link))
				links, files = append(links, link), append(files, file)
			}
			codeServerPaths = links
			m := &CodeServerManager{ctx: t.Context()}
			var tried []string

			for cs := range m.codeServers(prefix, tc.isRoot) {
				if cs.path != "" { // a failed install has no path
					tried = append(tried, cs.path)
				}
			}

			if tc.resolves {
				assert.Equal(t, files[1:], tried)
			} else {
				assert.Equal(t, links, tried)
			}
		})
	}
}

func TestHostWithOnlyItsOwnCodeServerKeepsIt(t *testing.T) {
	if runtime.GOOS == "darwin" && os.Getuid() == 0 {
		t.Skip("a root macOS host only runs code-server from its own install")
	}
	prefix := usePinnedEditorFixture(t, "")
	host := useHostCodeServer(t)
	second := filepath.Join(t.TempDir(), "code-server")
	require.NoError(t, os.WriteFile(second, nil, 0755))
	codeServerPaths = []string{second}
	require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))

	paths, errs := triedCodeServers(t.Context(), prefix)

	assert.Empty(t, errs, "it must not try to install anything")
	assert.Equal(t, []string{host, second}, paths)
	assert.True(t, isCodeServerInstalled())
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func setEditorInstallFailedAt(at time.Time) {
	editorInstallMu.Lock()
	defer editorInstallMu.Unlock()
	editorInstallFailedAt = at
}

// runEditorInstall stands in for an install that another session has started. The test finishes it.
func runEditorInstall(t *testing.T) *editorInstall {
	t.Helper()
	_, cancel := context.WithCancel(t.Context())
	install := &editorInstall{cancel: cancel, waiting: 1, done: make(chan struct{})}
	currentEditorInstall = install
	t.Cleanup(func() {
		cancel()
		editorInstallMu.Lock()
		defer editorInstallMu.Unlock()
		if currentEditorInstall == install {
			currentEditorInstall = nil
		}
	})
	return install
}

func TestHostWithABrokenAlpamonReleaseStillGetsThePinnedOne(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	useHostCodeServer(t)
	require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))
	broken := filepath.Join(prefix, "v4.146.0")

	for _, tc := range []struct {
		name           string
		marked, isRoot bool
		installs       bool
	}{
		{"root agent installed it", true, true, true},
		{"somebody else put it there", false, true, false},
		{"non-root agent, which marked none before", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if runtime.GOOS == "darwin" && (tc.isRoot || os.Getuid() == 0) {
				t.Skip("a root macOS host only runs code-server from its own install")
			}
			require.NoError(t, os.RemoveAll(broken))
			require.NoError(t, os.Mkdir(broken, 0755))
			if tc.marked {
				markEditorRelease(t, broken)
			}

			assert.Equal(t, tc.installs, needsPinnedRelease(prefix, tc.isRoot))
		})
	}
}

func TestSessionsShareTheResultOfOneInstall(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))
	installing := runEditorInstall(t)
	ctx, stop := context.WithCancel(t.Context())
	stoppedErr, waitingErr := make(chan error, 1), make(chan error, 2)
	try := func(ctx context.Context, result chan<- error) {
		_, errs := triedCodeServers(ctx, prefix)
		result <- errors.Join(errs...)
	}
	go try(ctx, stoppedErr)
	for range cap(waitingErr) {
		go try(t.Context(), waitingErr)
	}
	waiting := func() int {
		editorInstallMu.Lock()
		defer editorInstallMu.Unlock()
		return installing.waiting
	}
	require.Eventually(t, func() bool { return waiting() == 4 }, 10*time.Second, time.Millisecond)

	stop()

	assert.ErrorIs(t, <-stoppedErr, context.Canceled, "a stopped session must not wait for the install")
	assert.Equal(t, 3, waiting())
	failed := errors.New("download failed")
	installing.finish(failed)
	for range cap(waitingErr) {
		assert.ErrorIs(t, <-waitingErr, failed)
	}
}

func TestLastSessionToLeaveCancelsTheInstall(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))
	installing := runEditorInstall(t)
	canceled := false
	installing.cancel = func() { canceled = true }
	joined, running := joinEditorInstall(t.Context(), prefix, false)
	require.Same(t, installing, joined)
	require.True(t, running)

	installing.leave()
	assert.False(t, canceled, "another session still waits")
	joined.leave()
	assert.True(t, canceled)

	next, running := joinEditorInstall(t.Context(), prefix, false)
	assert.False(t, running, "a canceled install must not be joined")
	select {
	case <-next.done:
		t.Fatal("it must not run beside the canceled one")
	case <-time.After(50 * time.Millisecond):
	}
	installing.finish(context.Canceled)
	assert.ErrorContains(t, next.wait(t.Context()), "code-server installation failed")
	assert.Nil(t, currentEditorInstall)
}

func TestCheckInstalledReleaseRejectsAnotherVersion(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	release := pinnedEditorRelease(prefix)
	require.NoError(t, checkInstalledRelease(release, false))

	require.NoError(t, os.WriteFile(filepath.Join(release, "package.json"), []byte(`{"version":"4.100.0"}`), 0644))

	assert.ErrorContains(t, checkInstalledRelease(release, false), "holds code-server 4.100.0")
	assert.False(t, isCodeServerInstalled())
}

// newEditorTestManager returns a manager and the script of a code-server that becomes ready for it.
func newEditorTestManager(t *testing.T) (m *CodeServerManager, script string) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	dir, err := os.MkdirTemp("/tmp", "es-") // a socket path has to be short
	require.NoError(t, err)
	usr, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	m = &CodeServerManager{ctx: ctx, cancel: cancel, username: usr.Username, homeDir: dir,
		socketPath: filepath.Join(dir, "session", "cs.sock"), status: CodeServerStatusIdle,
		stopGrace: time.Second, terminateFn: terminateProcess,
		prepareSocketDir: func(m *CodeServerManager) error {
			return prepareTestEditorSocketDir(m, os.Geteuid(), os.Getegid(), os.Lchown)
		}}
	t.Cleanup(func() {
		_ = m.Stop()
		cancel()
		_ = os.RemoveAll(dir)
	})
	return m, "#!/bin/sh\nALPAMON_EDITOR_SOCKET_HELPER=1 exec '" + strings.ReplaceAll(exe, "'", "'\\''") + "' -test.run=^TestEditorSocketProcessHelper$ -- \"$@\"\n"
}

func TestEditorStartsNextCodeServerWhenOneCannotRun(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, release string)
	}{
		{"code-server exits", func(t *testing.T, release string) {
			require.NoError(t, os.WriteFile(releaseCodeServer(release), []byte("#!/bin/sh\nexit 1\n"), 0755))
		}},
		{"user cannot execute it", func(t *testing.T, release string) {
			if os.Geteuid() == 0 {
				t.Skip("root can execute it")
			}
			require.NoError(t, os.Chmod(releaseCodeServer(release), 0601))
		}},
		{"code-server never becomes ready", func(t *testing.T, release string) {
			require.NoError(t, os.WriteFile(releaseCodeServer(release), []byte("#!/bin/sh\nexec /bin/sleep 300\n"), 0755))
		}},
		{"code-server hangs and ignores SIGTERM", func(t *testing.T, release string) {
			require.NoError(t, os.WriteFile(releaseCodeServer(release), []byte("#!/bin/sh\ntrap '' TERM\nwhile :; do /bin/sleep 1; done\n"), 0755))
		}},
		{"Node.js does not start", func(t *testing.T, release string) {
			require.NoError(t, os.WriteFile(filepath.Join(release, "lib", "node"), []byte("#!/bin/sh\nexit 1\n"), 0755))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, script := newEditorTestManager(t)
			prefix := usePinnedEditorFixture(t, script)
			timeout := GetCodeServerConfig().StartupTimeout
			GetCodeServerConfig().StartupTimeout = 3 * time.Second
			t.Cleanup(func() { GetCodeServerConfig().StartupTimeout = timeout })
			tc.damage(t, pinnedEditorRelease(prefix))
			earlier := writeRunnableRelease(t, prefix, "v4.146.0", "#!/bin/sh\n")
			require.NoError(t, os.WriteFile(releaseCodeServer(earlier), []byte(script), 0755))

			require.NoError(t, m.doStart())

			status, _ := m.Status()
			assert.Equal(t, CodeServerStatusReady, status)
			assert.Equal(t, releaseCodeServer(earlier), m.proc.cmd.Path)
		})
	}
}

func TestEditorThatExitsRightAfterTheProbeIsNotReady(t *testing.T) {
	m, script := newEditorTestManager(t)
	probed := filepath.Join(t.TempDir(), "probed")
	prefix := usePinnedEditorFixture(t, "#!/bin/sh\nwhile [ ! -e '"+probed+"' ]; do /bin/sleep 0.05; done\nexit 1\n")
	earlier := writeRunnableRelease(t, prefix, "v4.146.0", "#!/bin/sh\n")
	require.NoError(t, os.WriteFile(releaseCodeServer(earlier), []byte(script), 0755))
	var probe sync.Once
	m.dialReady = func() (conn net.Conn, err error) {
		probe.Do(func() {
			m.mu.RLock()
			done := m.proc.done
			m.mu.RUnlock()
			assert.NoError(t, os.WriteFile(probed, nil, 0644))
			<-done // the socket answered, and then the process exited
			conn, _ = net.Pipe()
		})
		if conn != nil {
			return conn, nil
		}
		return m.dialSocket()
	}

	require.NoError(t, m.doStart())

	status, _ := m.Status()
	assert.Equal(t, CodeServerStatusReady, status)
	assert.Equal(t, releaseCodeServer(earlier), m.proc.cmd.Path)
}

func TestStopWaitsForACodeServerThatTheStartIsEnding(t *testing.T) {
	m, _ := newEditorTestManager(t)
	usePinnedEditorFixture(t, "#!/bin/sh\ntrap '/bin/sleep 0.5; exit 1' TERM\nwhile :; do /bin/sleep 0.05; done\n")
	timeout := GetCodeServerConfig().StartupTimeout
	GetCodeServerConfig().StartupTimeout = time.Second
	t.Cleanup(func() { GetCodeServerConfig().StartupTimeout = timeout })
	m.stopGrace = 10 * time.Second
	ending := make(chan *codeServerProcess, 2)
	m.terminateFn = func(p *os.Process) error {
		ending <- m.proc // the start still owns it, and nothing replaces it before it is gone
		return terminateProcess(p)
	}
	started := make(chan error, 1)
	go func() { started <- m.doStart() }()
	proc := <-ending

	require.NoError(t, m.Stop())

	select {
	case <-proc.done:
	default:
		t.Error("Stop returned while the code-server was still running")
	}
	assert.Error(t, <-started)
	assert.NoDirExists(t, filepath.Dir(m.socketPath))
}

func TestEditorUsesTheInstallOfAnotherSessionWhenTheFallbackFails(t *testing.T) {
	m, script := newEditorTestManager(t)
	prefix := usePinnedEditorFixture(t, "")
	require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))
	tried := filepath.Join(t.TempDir(), "tried")
	earlier := writeRunnableRelease(t, prefix, "v4.146.0", "#!/bin/sh\n")
	require.NoError(t, os.WriteFile(releaseCodeServer(earlier), []byte("#!/bin/sh\n: > '"+tried+"'\nexit 1\n"), 0755))
	installing := runEditorInstall(t)
	started := make(chan error, 1)
	go func() { started <- m.doStart() }()
	require.Eventually(t, func() bool {
		_, err := os.Stat(tried)
		status, _ := m.Status()
		return err == nil && status == CodeServerStatusInstalling
	}, 10*time.Second, 10*time.Millisecond, "the status must say what the session waits for")

	pinned := writeRunnableRelease(t, prefix, "v"+editorReleaseVersion, "#!/bin/sh\n")
	require.NoError(t, os.WriteFile(releaseCodeServer(pinned), []byte(script), 0755))
	installing.finish(nil)

	require.NoError(t, <-started)
	assert.Equal(t, releaseCodeServer(pinned), m.proc.cmd.Path)
	assert.Equal(t, 1, installing.waiting, "the session must have left the install")
}

func TestEditorThatStartsAFallbackLeavesTheInstallOfAnotherSession(t *testing.T) {
	m, script := newEditorTestManager(t)
	prefix := usePinnedEditorFixture(t, "")
	require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))
	earlier := writeRunnableRelease(t, prefix, "v4.146.0", "#!/bin/sh\n")
	require.NoError(t, os.WriteFile(releaseCodeServer(earlier), []byte(script), 0755))
	installing := runEditorInstall(t)

	require.NoError(t, m.doStart())

	assert.Equal(t, releaseCodeServer(earlier), m.proc.cmd.Path)
	assert.Equal(t, 1, installing.waiting, "only the session that started the install may keep it alive")
}

func TestEditorStartReportsWhyThePreferredCodeServerCannotRun(t *testing.T) {
	m, _ := newEditorTestManager(t)
	prefix := usePinnedEditorFixture(t, "")
	require.NoError(t, os.WriteFile(filepath.Join(pinnedEditorRelease(prefix), "lib", "node"), []byte("#!/bin/sh\necho GLIBC_2.28 not found >&2\nexit 1\n"), 0755))
	writeRunnableRelease(t, prefix, "v4.146.0", "#!/bin/sh\nexit 1\n")

	err := m.doStart()

	assert.ErrorContains(t, err, "cannot run on this host")
	assert.ErrorContains(t, err, "GLIBC_2.28 not found")
}

func TestEditorRunsEachCodeServerFileOnce(t *testing.T) {
	for _, starts := range []bool{true, false} {
		t.Run(fmt.Sprintf("process starts: %t", starts), func(t *testing.T) {
			m, _ := newEditorTestManager(t)
			runs := filepath.Join(t.TempDir(), "runs")
			prefix := usePinnedEditorFixture(t, "#!/bin/sh\necho run >> '"+runs+"'\nexit 1\n")
			link := filepath.Join(t.TempDir(), "code-server")
			require.NoError(t, os.Symlink(releaseCodeServer(pinnedEditorRelease(prefix)), link))
			codeServerPaths = []string{link}
			prepare, attempts := m.prepareSocketDir, 0
			m.prepareSocketDir = func(m *CodeServerManager) error {
				if attempts++; attempts == 1 && !starts {
					return errors.New("not started")
				}
				return prepare(m)
			}

			assert.Error(t, m.doStart())

			assert.Equal(t, map[bool]int{true: 1, false: 2}[starts], attempts)
			data, err := os.ReadFile(runs)
			require.NoError(t, err)
			assert.Equal(t, "run\n", string(data))
		})
	}
}

func TestEditorStartReportsAFailedInstallWhenTheFallbackFailsToo(t *testing.T) {
	m, _ := newEditorTestManager(t)
	prefix := usePinnedEditorFixture(t, "")
	require.NoError(t, os.RemoveAll(pinnedEditorRelease(prefix)))
	writeRunnableRelease(t, prefix, "v4.146.0", "#!/bin/sh\nexit 1\n")

	assert.ErrorContains(t, m.doStart(), "code-server installation failed")
}

func TestEditorStartDoesNotTryNextCodeServerAfterStop(t *testing.T) {
	m, script := newEditorTestManager(t)
	prefix := usePinnedEditorFixture(t, "#!/bin/sh\nexec /bin/sleep 300\n")
	earlier := writeRunnableRelease(t, prefix, "v4.146.0", "#!/bin/sh\n")
	require.NoError(t, os.WriteFile(releaseCodeServer(earlier), []byte(script), 0755))
	var stop sync.Once
	stopped := make(chan struct{})
	m.dialReady = func() (net.Conn, error) {
		stop.Do(func() { go func() { defer close(stopped); _ = m.Stop() }() })
		return nil, errors.New("not ready")
	}

	err := m.doStart()

	assert.Error(t, err)
	<-stopped
	status, _ := m.Status()
	assert.Equal(t, CodeServerStatusStopped, status)
	assert.Nil(t, m.proc)
	assert.NoDirExists(t, filepath.Dir(m.socketPath))
}

func TestEditorCleansUpOnlyAfterRootStartedThePinnedRelease(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs a root-owned release")
	}
	for _, starts := range []bool{false, true} {
		t.Run(fmt.Sprintf("pinned release starts: %t", starts), func(t *testing.T) {
			m, script := newEditorTestManager(t)
			usePinnedEditorFixture(t, "")
			prefix, err := os.MkdirTemp("/opt", "alpamon-test-")
			require.NoError(t, err)
			t.Cleanup(func() { _ = os.RemoveAll(prefix) })
			require.NoError(t, os.Chmod(prefix, 0755))
			editorInstallLocation = func() (string, bool, error) { return prefix, true, nil }
			pinned := writeRunnableRelease(t, prefix, "v"+editorReleaseVersion, "#!/bin/sh\n")
			earlier := writeRunnableRelease(t, prefix, "v4.146.0", "#!/bin/sh\n")
			for _, release := range []string{pinned, earlier} {
				markEditorRelease(t, release)
				require.NoError(t, os.WriteFile(releaseCodeServer(release), []byte(script), 0755))
			}
			if !starts {
				require.NoError(t, os.WriteFile(releaseCodeServer(pinned), []byte("#!/bin/sh\nexit 1\n"), 0755))
			}

			require.NoError(t, m.doStart())

			if starts {
				assert.Equal(t, releaseCodeServer(pinned), m.proc.cmd.Path)
				_, err = os.Lstat(earlier)
				assert.ErrorIs(t, err, os.ErrNotExist)
			} else {
				assert.Equal(t, releaseCodeServer(earlier), m.proc.cmd.Path)
				assert.DirExists(t, earlier)
			}
		})
	}
}

func TestHostCodeServersDarwinRootIgnoresPATH(t *testing.T) {
	if _, err := os.Stat(rootCodeServerPrefix); err == nil {
		t.Skip("this host has the root macOS install")
	}
	useHostCodeServer(t)

	assert.Empty(t, slices.Collect(hostCodeServers("darwin", true)))
}

func TestHostCodeServersListsPATHThenHomeThenSystem(t *testing.T) {
	onPath := useHostCodeServer(t)
	write := func(path string, mode os.FileMode) string {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
		require.NoError(t, os.WriteFile(path, nil, mode))
		return path
	}
	laterOnPath := write(filepath.Join(t.TempDir(), "code-server"), 0755)
	notExecutable := write(filepath.Join(t.TempDir(), "code-server"), 0644)
	inHome := write(filepath.Join(os.Getenv("HOME"), ".local", "bin", "code-server"), 0755)
	system := write(filepath.Join(t.TempDir(), "code-server"), 0755)
	codeServerPaths = []string{system, notExecutable}
	t.Setenv("PATH", strings.Join([]string{filepath.Dir(notExecutable), filepath.Dir(onPath), "relative", filepath.Dir(laterOnPath)}, string(filepath.ListSeparator)))

	assert.Equal(t, []string{onPath, laterOnPath, inHome, system}, slices.Collect(hostCodeServers("linux", false)))
	assert.Equal(t, []string{onPath, laterOnPath, system}, slices.Collect(hostCodeServers("linux", true)), "root skips the home directory")
}

func TestReplacingAnUnusableReleaseKeepsWhatAlpamonDidNotInstall(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	release := pinnedEditorRelease(prefix)
	require.NoError(t, os.RemoveAll(release))
	stage := filepath.Join(prefix, "release-stage")
	writeEditorRuntimeFixture(t, stage)
	publish := func() error {
		_ = os.Remove(filepath.Join(stage, editorReleaseMarker))
		return publishEditorRelease(stage, release, false)
	}
	mine := filepath.Join(release, "mine")

	require.NoError(t, os.Mkdir(release, 0755))
	require.NoError(t, os.WriteFile(mine, nil, 0644))
	assert.ErrorContains(t, publish(), "was not installed by Alpamon")
	assert.FileExists(t, mine)

	markEditorRelease(t, release)
	pid, stop := startEditorReleaseProcess(t, release)
	editorProcessIDs = func() ([]int32, error) { return []int32{pid}, nil }
	assert.ErrorContains(t, publish(), "a process still runs from")
	assert.FileExists(t, mine)
	looks := 0
	editorProcessIDs = func() ([]int32, error) { // it starts right after the first look
		if looks++; looks == 1 {
			return nil, nil
		}
		return []int32{pid}, nil
	}
	assert.ErrorContains(t, publish(), "a process still runs from")
	assert.FileExists(t, mine)
	stop()

	target := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.Rename(release, target))
	require.NoError(t, os.Symlink(target, release))
	assert.ErrorContains(t, publish(), "was not installed by Alpamon")
	assert.FileExists(t, filepath.Join(target, "mine"))

	require.NoError(t, os.Remove(release))
	require.NoError(t, os.Rename(target, release))
	interrupted := markEditorRelease(t, filepath.Join(prefix, editorReleaseRemovingPrefix+"v"+editorReleaseVersion))
	require.NoError(t, publish())
	require.NoError(t, checkInstalledRelease(release, false))
	assert.NoDirExists(t, interrupted)
	assert.True(t, hasEditorMarker(release), "a later repair needs the marker")
	_, err := os.Lstat(mine)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// markEditorRelease leaves what a root agent leaves in a release it installed.
func markEditorRelease(t *testing.T, release string) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(release, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(release, editorReleaseMarker), nil, 0600))
	return release
}

func TestRemoveStaleEditorReleasesRemovesOnlyReleasesAlpamonInstalled(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	removed := []string{"v4.146.0", editorReleaseRemovingPrefix + "v4.143.0"}
	for _, name := range removed {
		require.NoError(t, os.MkdirAll(filepath.Join(markEditorRelease(t, filepath.Join(prefix, name)), "lib"), 0755))
	}
	marked := []string{"v" + editorReleaseVersion, "v99.0.0", "release-stage", "v4.146", "v4.146.0-extra"}
	for _, name := range marked {
		markEditorRelease(t, filepath.Join(prefix, name))
	}
	unmarked := []string{"v4.142.0", editorReleaseRemovingPrefix + "v4.141.0"}
	for _, name := range unmarked {
		require.NoError(t, os.Mkdir(filepath.Join(prefix, name), 0755))
	}
	target := markEditorRelease(t, filepath.Join(t.TempDir(), "elsewhere"))
	require.NoError(t, os.Symlink(target, filepath.Join(prefix, "v4.145.0")))
	versionFile := filepath.Join(prefix, "v4.144.0")
	require.NoError(t, os.WriteFile(versionFile, nil, 0644))

	require.NoError(t, removeStaleEditorReleases(prefix))

	for _, name := range append(removed, editorReleaseRemovingPrefix+"v4.146.0") {
		_, err := os.Lstat(filepath.Join(prefix, name))
		assert.ErrorIs(t, err, os.ErrNotExist)
	}
	for _, name := range append(marked, unmarked...) {
		assert.DirExists(t, filepath.Join(prefix, name))
	}
	assert.FileExists(t, filepath.Join(target, editorReleaseMarker))
	assert.FileExists(t, versionFile)
}

func TestRemoveStaleEditorReleasesRefusesASymlinkedPrefix(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	stale := markEditorRelease(t, filepath.Join(prefix, "v4.146.0"))
	link := filepath.Join(t.TempDir(), "prefix")
	require.NoError(t, os.Symlink(prefix, link))

	err := removeStaleEditorReleases(link)

	assert.ErrorContains(t, err, "is not a directory")
	assert.DirExists(t, stale)
}

func TestRemoveStaleEditorReleasesWaitsForEditorsThatAreStarting(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	stale := markEditorRelease(t, filepath.Join(prefix, "v4.146.0"))
	editorStarts.RLock()

	err := removeStaleEditorReleases(prefix)

	editorStarts.RUnlock()
	require.NoError(t, err)
	assert.DirExists(t, stale)

	require.NoError(t, removeStaleEditorReleases(prefix))

	_, err = os.Lstat(stale)
	assert.ErrorIs(t, err, os.ErrNotExist)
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

func TestRemoveStaleEditorReleasesKeepsRunningReleaseUntilProcessExits(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	running := markEditorRelease(t, filepath.Join(prefix, "v4.14.01"))
	other := markEditorRelease(t, filepath.Join(prefix, "v4.14.0"))
	pid, stop := startEditorReleaseProcess(t, running)
	pids := []int32{pid}
	editorProcessIDs = func() ([]int32, error) { return pids, nil }

	require.NoError(t, removeStaleEditorReleases(prefix))

	assert.FileExists(t, filepath.Join(running, "lib", "node"))
	_, err := os.Lstat(other)
	assert.ErrorIs(t, err, os.ErrNotExist)
	stop()
	pids = nil

	require.NoError(t, removeStaleEditorReleases(prefix))

	_, err = os.Lstat(running)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestRemoveStaleEditorReleasesKeepsReleaseStartedAfterFirstLook(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	stale := markEditorRelease(t, filepath.Join(prefix, "v4.146.0"))
	var pids []int32
	editorProcessIDs = func() ([]int32, error) {
		seen := pids
		if pids == nil {
			pid, _ := startEditorReleaseProcess(t, stale)
			pids = []int32{pid}
		}
		return seen, nil
	}

	err := removeStaleEditorReleases(prefix)

	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(stale, "lib", "node"))
	_, err = os.Lstat(filepath.Join(prefix, editorReleaseRemovingPrefix+"v4.146.0"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestRemoveStaleEditorReleasesRestoresReleaseWhenSecondLookFails(t *testing.T) {
	prefix := usePinnedEditorFixture(t, "")
	stale := markEditorRelease(t, filepath.Join(prefix, "v4.146.0"))
	unavailable := errors.New("process list unavailable")
	looks := 0
	editorProcessIDs = func() ([]int32, error) {
		if looks++; looks > 1 {
			return nil, unavailable
		}
		return nil, nil
	}

	err := removeStaleEditorReleases(prefix)

	assert.ErrorIs(t, err, unavailable)
	assert.DirExists(t, stale)
}

func TestRemoveStaleEditorReleasesKeepsAllWhenAProcessCannotBeInspected(t *testing.T) {
	if _, err := (&process.Process{Pid: 1}).Exe(); !errors.Is(err, os.ErrPermission) {
		t.Skip("needs a process this account cannot inspect")
	}
	prefix := usePinnedEditorFixture(t, "")
	stale := markEditorRelease(t, filepath.Join(prefix, "v4.146.0"))
	editorProcessIDs = func() ([]int32, error) { return []int32{1}, nil }

	err := removeStaleEditorReleases(prefix)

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
	prefix := usePinnedEditorFixture(t, "#!/bin/sh\numask > umask\n")

	want, err := exec.CommandContext(t.Context(), "/bin/sh", "-c", "umask").Output()
	require.NoError(t, err)
	userDataDir, err := setupUserDataDir(t.Context(), home, "", "")
	require.NoError(t, err)
	socketDir := filepath.Join(home, "sockets", "session")
	m := &CodeServerManager{homeDir: home, socketPath: filepath.Join(socketDir, "editor.sock")}
	require.NoError(t, prepareEditorSocketDir(m))
	t.Cleanup(func() { _ = m.socketRoot.Close() })

	cmd, err := startCodeServerProcess(t.Context(), m, releaseCodeServer(pinnedEditorRelease(prefix)), userDataDir)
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
