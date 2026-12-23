package fileinstall

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// testHost returns a host whose root is a new directory with etc/app in it.
func testHost(t *testing.T) (host, string) {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o755))
	dir := filepath.Join(root, "etc/app")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "home/me"), 0o777))
	return newTestHost(root), dir
}

func newTestHost(root string) host {
	return host{root: root, owner: uint32(os.Getuid()), labelAttribute: "user.fileinstall-label",
		newLabel: func(string) ([]byte, error) { return nil, nil }}
}

// request returns a request for a new source file with content.
func (h host) request(t *testing.T, content string) *Request {
	t.Helper()
	file, err := os.CreateTemp(filepath.Join(h.root, "home/me"), "source")
	require.NoError(t, err)
	require.NoError(t, file.Close())
	write(t, file.Name(), content)
	sum := sha256.Sum256([]byte(content))
	return &Request{Source: strings.TrimPrefix(file.Name(), h.root), SHA256: hex.EncodeToString(sum[:]), Mode: 0o640,
		Owner: strconv.Itoa(os.Getuid()), Group: strconv.Itoa(os.Getgid()), Target: "/etc/app/config"}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

// files returns the content of every file in dir by name.
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	found := map[string]string{}
	for _, entry := range entries {
		content, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		require.NoError(t, err)
		found[entry.Name()] = string(content)
	}
	return found
}

func TestInstallCreatesTheTarget(t *testing.T) {
	h, dir := testHost(t)
	require.NoError(t, h.install(h.request(t, "new\n")))
	assert.Equal(t, map[string]string{"config": "new\n"}, files(t, dir))
	info, err := os.Stat(filepath.Join(dir, "config"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode())
}

func TestInstallAcceptsEmptyAndLargestContent(t *testing.T) {
	for _, content := range []string{"", strings.Repeat("x", MaxSize)} {
		h, dir := testHost(t)
		require.NoError(t, h.install(h.request(t, content)))
		assert.Equal(t, sha256.Sum256([]byte(content)), sha256.Sum256([]byte(files(t, dir)["config"])))
	}
}

func TestInstallReplacesOnlyThisName(t *testing.T) {
	h, dir := testHost(t)
	write(t, filepath.Join(dir, "config"), "old\n")
	require.NoError(t, os.Link(filepath.Join(dir, "config"), filepath.Join(dir, "other")))
	open, err := os.Open(filepath.Join(dir, "config"))
	require.NoError(t, err)
	defer func() { _ = open.Close() }()

	require.NoError(t, h.install(h.request(t, "new\n")))

	assert.Equal(t, map[string]string{"config": "new\n", "other": "old\n"}, files(t, dir))
	old, err := io.ReadAll(open)
	require.NoError(t, err)
	assert.Equal(t, "old\n", string(old))
}

func TestInstallGivesOneAnswerForEverySourceProblem(t *testing.T) {
	const want = "SOURCE must be a regular file of at most 64 KB that root can read, on a path without symlinks, " +
		"with the SHA-256 in --sha256. Nothing was written"
	for name, change := range map[string]func(t *testing.T, h host, r *Request){
		"other content":     func(t *testing.T, h host, r *Request) { write(t, h.root+r.Source, "bad\n") },
		"cut":               func(t *testing.T, h host, r *Request) { write(t, h.root+r.Source, "new") },
		"empty":             func(t *testing.T, h host, r *Request) { write(t, h.root+r.Source, "") },
		"too large":         func(t *testing.T, h host, r *Request) { *r = *h.request(t, strings.Repeat("x", MaxSize+1)) },
		"missing":           func(t *testing.T, h host, r *Request) { require.NoError(t, os.Remove(h.root+r.Source)) },
		"missing directory": func(_ *testing.T, _ host, r *Request) { r.Source = "/no/such/file" },
		"directory":         func(_ *testing.T, _ host, r *Request) { r.Source = "/home/me" },
		"symlink": func(t *testing.T, h host, r *Request) {
			require.NoError(t, os.Symlink(filepath.Base(r.Source), h.root+r.Source+"-link"))
			r.Source += "-link"
		},
		"symlink above": func(t *testing.T, h host, r *Request) {
			require.NoError(t, os.Symlink("me", filepath.Join(h.root, "home/link")))
			r.Source = "/home/link/" + filepath.Base(r.Source)
		},
		"pipe": func(t *testing.T, h host, r *Request) {
			require.NoError(t, os.Remove(h.root+r.Source))
			require.NoError(t, unix.Mkfifo(h.root+r.Source, 0o600))
		},
		"not readable": func(t *testing.T, h host, r *Request) {
			if os.Getuid() == 0 {
				t.Skip("root reads every file")
			}
			require.NoError(t, os.Chmod(h.root+r.Source, 0))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, dir := testHost(t)
			write(t, filepath.Join(dir, "config"), "old\n")
			// Looking at this target would give another answer.
			require.NoError(t, os.Chmod(dir, 0o775))
			request := h.request(t, "new\n")
			change(t, h, request)
			assert.EqualError(t, h.install(request), want)
			assert.Equal(t, map[string]string{"config": "old\n"}, files(t, dir))
		})
	}
}

func TestReadSourceOpensNoDevice(t *testing.T) {
	_, err := system.readSource("/dev/zero")
	assert.ErrorIs(t, err, errSource)
}

func TestReadSourceRefusesContentInAFileOfSizeZero(t *testing.T) {
	info, err := os.Stat("/proc/version")
	require.NoError(t, err)
	require.Zero(t, info.Size())
	_, err = system.readSource("/proc/version")
	assert.ErrorIs(t, err, errSource)
}

func TestReadSourceDoesNotWait(t *testing.T) {
	h, _ := testHost(t)
	request := h.request(t, "new\n")
	held, err := os.OpenFile(h.root+request.Source, os.O_RDWR, 0)
	require.NoError(t, err)
	defer func() { _ = held.Close() }()
	if _, err := unix.FcntlInt(held.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		t.Skipf("no leases here: %v", err)
	}
	_, err = h.readSource(request.Source)
	assert.ErrorIs(t, err, unix.EAGAIN)
	assert.ErrorIs(t, h.install(request), errSource)
}

func TestReadUpToReturnsReadErrors(t *testing.T) {
	var pipe [2]int
	require.NoError(t, unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC))
	defer func() { _, _ = unix.Close(pipe[0]), unix.Close(pipe[1]) }()
	_, err := readUpTo(pipe[0], 1)
	assert.ErrorIs(t, err, unix.EAGAIN)
}

// labelOf returns the label of a file, or "" if it has none.
func (h host) labelOf(t *testing.T, name string) string {
	t.Helper()
	label := make([]byte, 100)
	size, err := unix.Getxattr(name, h.labelAttribute, label)
	if errors.Is(err, unix.ENODATA) {
		return ""
	}
	require.NoError(t, err)
	return string(label[:size])
}

func labelTestHost(t *testing.T) (host, string) {
	t.Helper()
	h, dir := testHost(t)
	if err := unix.Setxattr(dir, h.labelAttribute, []byte("directory"), 0); err != nil {
		t.Skipf("no user attributes here: %v", err)
	}
	return h, filepath.Join(dir, "config")
}

func TestInstallLabelsANewTargetForItsPath(t *testing.T) {
	h, target := labelTestHost(t)
	h.newLabel = func(name string) ([]byte, error) {
		assert.NoFileExists(t, target)
		return []byte("label of " + name), nil
	}
	require.NoError(t, h.install(h.request(t, "new\n")))
	assert.Equal(t, "label of /etc/app/config", h.labelOf(t, target))
}

func TestInstallKeepsTheLabelOfAnOldTarget(t *testing.T) {
	h, target := labelTestHost(t)
	write(t, target, "old\n")
	require.NoError(t, unix.Setxattr(target, h.labelAttribute, []byte("own"), 0))
	h.newLabel = func(string) ([]byte, error) { return nil, errors.New("not needed") }
	require.NoError(t, h.install(h.request(t, "new\n")))
	assert.Equal(t, "own", h.labelOf(t, target))
}

func TestInstallCreatesNoTargetWithoutItsLabel(t *testing.T) {
	for name, change := range map[string]func(*host){
		"lookup fails": func(h *host) { h.newLabel = func(string) ([]byte, error) { return nil, errors.New("no answer") } },
		// No file system has attributes with this prefix.
		"setting fails": func(h *host) { h.labelAttribute = "none.label" },
	} {
		t.Run(name, func(t *testing.T) {
			h, target := labelTestHost(t)
			h.newLabel = func(string) ([]byte, error) { return []byte("policy"), nil }
			request, broken := h.request(t, "new\n"), h
			change(&broken)

			err := broken.install(request)
			assert.ErrorContains(t, err, "/etc/app/config was not changed: could not ")
			assert.ErrorContains(t, err, "SELinux label")
			assert.Empty(t, files(t, filepath.Dir(target)))

			require.NoError(t, h.install(request))
			assert.Equal(t, "policy", h.labelOf(t, target))
		})
	}
}

func TestLookUpLabel(t *testing.T) {
	const arguments = `[ "$*" = "-r -b file -t 32768 -k /etc/app/config" ] || exit 9; `
	for _, tc := range []struct{ name, script, want, problem string }{
		{"label", `echo "Default context: system_u:object_r:etc_t:s0"`, "system_u:object_r:etc_t:s0\x00", ""},
		{"no label for the path", `echo "ERROR: selabel_lookup failed to find a valid context." >&2; exit 255`, "", ""},
		{"no policy", `echo "ERROR: selabel_open - Could not obtain handle." >&2; exit 255`, "", "Could not obtain handle"},
		{"no answer", `:`, "", "unexpected answer"},
		{"another answer", `echo "system_u:object_r:etc_t:s0"`, "", "unexpected answer"},
		{"two lines", `echo "Default context: a"; echo b`, "", "unexpected answer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := filepath.Join(t.TempDir(), "lookup")
			require.NoError(t, os.WriteFile(script, []byte("#!/bin/sh\n"+arguments+tc.script+"\n"), 0o700))
			label, err := lookUpLabel(script, "/etc/app/config")
			assert.Equal(t, tc.want, string(label))
			if tc.problem == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.problem)
			}
		})
	}
	_, err := lookUpLabel("/no/such/program", "/etc/app/config")
	assert.EqualError(t, err, "/no/such/program is missing. Install the package libselinux-utils, or selinux-utils on Debian and Ubuntu")
}

func TestInstallRefusesTargets(t *testing.T) {
	for name, prepare := range map[string]func(t *testing.T, h *host, dir string){
		"symlink": func(t *testing.T, _ *host, dir string) {
			require.NoError(t, os.Symlink("other", filepath.Join(dir, "config")))
		},
		"directory": func(t *testing.T, _ *host, dir string) {
			require.NoError(t, os.Mkdir(filepath.Join(dir, "config"), 0o755))
		},
		"pipe": func(t *testing.T, _ *host, dir string) {
			require.NoError(t, unix.Mkfifo(filepath.Join(dir, "config"), 0o600))
		},
		"missing directory": func(t *testing.T, _ *host, dir string) {
			require.NoError(t, os.Remove(dir))
		},
		"directory is a symlink": func(t *testing.T, _ *host, dir string) {
			require.NoError(t, os.Rename(dir, dir+"2"))
			require.NoError(t, os.Symlink("app2", dir))
		},
		"directory is a file": func(t *testing.T, _ *host, dir string) {
			require.NoError(t, os.Remove(dir))
			write(t, dir, "")
		},
		"group can write": func(t *testing.T, _ *host, dir string) {
			require.NoError(t, os.Chmod(dir, 0o775))
		},
		"others can write above": func(t *testing.T, _ *host, dir string) {
			require.NoError(t, os.Chmod(filepath.Dir(dir), 0o757))
		},
		"another owner": func(_ *testing.T, h *host, _ string) { h.owner++ },
	} {
		t.Run(name, func(t *testing.T) {
			h, dir := testHost(t)
			prepare(t, &h, dir)
			err := h.install(h.request(t, "new\n"))
			require.Error(t, err)
			assert.NotErrorIs(t, err, errSource)
			assert.NotContains(t, err.Error(), "was not changed", "it was refused before anything was created")
			left, _ := filepath.Glob(filepath.Join(h.root, "etc/*/.alpamon-*"))
			assert.Empty(t, left)
		})
	}
}

func TestInstallNamesTheWayOnForASharedDirectory(t *testing.T) {
	h, dir := testHost(t)
	require.NoError(t, os.Chmod(dir, 0o775))
	err := h.install(h.request(t, "new\n"))
	assert.EqualError(t, err, "/etc/app must belong to root and be writable by root only. "+
		"Nothing was written. Plain `sudo install` still works, but it checks neither the content nor the directory")
	assert.Empty(t, files(t, dir))
}

func TestInstallLeavesTheTargetWhenAStepFails(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may set any owner")
	}
	h, dir := testHost(t)
	write(t, filepath.Join(dir, "config"), "old\n")
	request := h.request(t, "new\n")
	request.Owner = "0"
	assert.ErrorContains(t, h.install(request), "/etc/app/config was not changed: could not set the owner")
	assert.Equal(t, map[string]string{"config": "old\n"}, files(t, dir))
}

// TestInstallWaitsForALeaseOnTheOldTarget also looks at the temporary files
// while the install waits: their owner and mode are not set yet.
func TestInstallWaitsForALeaseOnTheOldTarget(t *testing.T) {
	h, dir := testHost(t)
	target := filepath.Join(dir, "config")
	write(t, target, "old\n")
	held, err := os.OpenFile(target, os.O_RDWR, 0)
	require.NoError(t, err)
	defer func() { _ = held.Close() }()
	if _, err := unix.FcntlInt(held.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		t.Skipf("no leases here: %v", err)
	}
	request, done := h.request(t, "new\n"), make(chan error, 1)
	go func() { done <- h.install(request) }()

	require.Eventually(t, func() bool {
		lease, err := unix.FcntlInt(held.Fd(), unix.F_GETLEASE, 0)
		return err == nil && lease != unix.F_WRLCK
	}, 10*time.Second, time.Millisecond, "nobody asked for the lease")
	temporary, err := filepath.Glob(filepath.Join(dir, temporaryPrefix("config")+"*"))
	require.NoError(t, err)
	require.Len(t, temporary, 1)
	for name, want := range map[string]os.FileMode{temporary[0]: os.ModeDir | 0o700, filepath.Join(temporary[0], newFile): 0o600} {
		info, err := os.Stat(name)
		require.NoError(t, err)
		assert.Equal(t, want, info.Mode())
	}
	_, err = unix.FcntlInt(held.Fd(), unix.F_SETLEASE, unix.F_UNLCK)
	require.NoError(t, err)

	require.NoError(t, <-done)
	assert.Equal(t, map[string]string{"config": "new\n"}, files(t, dir))
}

func TestInstallKeepsNoInheritedACL(t *testing.T) {
	h, dir := testHost(t)
	const unused = 1<<32 - 1
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range []struct {
		tag, permissions uint16
		id               uint32
	}{{0x01, 7, unused}, {0x02, 6, 12345}, {0x04, 5, unused}, {0x10, 7, unused}, {0x20, 5, unused}} {
		acl = binary.LittleEndian.AppendUint16(acl, entry.tag)
		acl = binary.LittleEndian.AppendUint16(acl, entry.permissions)
		acl = binary.LittleEndian.AppendUint32(acl, entry.id)
	}
	if err := unix.Setxattr(dir, "system.posix_acl_default", acl, 0); err != nil {
		t.Skipf("no ACLs here: %v", err)
	}
	control := filepath.Join(dir, "control")
	write(t, control, "")
	_, err := unix.Getxattr(control, aclAttribute, nil)
	require.NoError(t, err, "a plain new file inherits the entries")

	require.NoError(t, h.install(h.request(t, "new\n")))

	target := filepath.Join(dir, "config")
	_, err = unix.Getxattr(target, aclAttribute, nil)
	assert.ErrorIs(t, err, unix.ENODATA)
	info, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode())
}

func TestInstallRefusesUnknownAccounts(t *testing.T) {
	h, dir := testHost(t)
	for _, change := range []func(*Request){
		func(r *Request) { r.Owner = "no-such-account" },
		func(r *Request) { r.Group = "no-such-group" },
	} {
		request := h.request(t, "new\n")
		change(request)
		assert.ErrorContains(t, h.install(request), "no-such-")
	}
	assert.Empty(t, files(t, dir))
}

func TestInstallRemovesLeftoversForItsTarget(t *testing.T) {
	h, dir := testHost(t)
	interrupted := temporaryPrefix("config") + rand.Text()
	other := temporaryPrefix("other") + rand.Text()
	for _, name := range []string{interrupted, temporaryPrefix("config") + rand.Text(), other} {
		require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0o700))
	}
	leftover := filepath.Join(dir, interrupted, newFile)
	write(t, leftover, "partial")
	open, err := os.OpenFile(leftover, os.O_WRONLY, 0)
	require.NoError(t, err)
	defer func() { _ = open.Close() }()

	require.NoError(t, h.install(h.request(t, "new\n")))
	_, err = open.WriteString("late")
	require.NoError(t, err)

	require.NoError(t, os.Remove(filepath.Join(dir, other)), "it belongs to another target")
	assert.Equal(t, map[string]string{"config": "new\n"}, files(t, dir))
}

func TestInstallKeepsCopiesOfLeftovers(t *testing.T) {
	h, dir := testHost(t)
	temporary := temporaryPrefix("config") + rand.Text()
	kept := map[string]string{"config": "new\n"}
	for _, name := range []string{temporary + ".bak", temporary + "2", strings.ToLower(temporary), temporaryPrefix("config") + "backup"} {
		require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0o700))
		write(t, filepath.Join(dir, name, newFile), "backup")
		kept[filepath.Join(name, newFile)] = "backup"
	}

	require.NoError(t, h.install(h.request(t, "new\n")))
	for name, content := range kept {
		got, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.Equal(t, content, string(got))
	}
}

func TestInstallAlwaysShowsOneWholeFile(t *testing.T) {
	h, dir := testHost(t)
	contents := []string{strings.Repeat("a", 40_000), strings.Repeat("b", 60_000)}
	require.NoError(t, h.install(h.request(t, contents[0])))

	var writers sync.WaitGroup
	done := make(chan struct{})
	for _, content := range contents {
		request := h.request(t, content)
		writers.Go(func() {
			for range 30 {
				// A run may lose to the other one, and then changes nothing.
				_ = h.install(request)
			}
		})
	}
	go func() { writers.Wait(); close(done) }()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		content, err := os.ReadFile(filepath.Join(dir, "config"))
		require.NoError(t, err)
		require.True(t, string(content) == contents[0] || string(content) == contents[1], "%d bytes", len(content))
	}
	assert.Len(t, files(t, dir), 1)
}

func TestMainReportsOutcome(t *testing.T) {
	var output bytes.Buffer
	assert.Equal(t, 1, Main([]string{"--help"}, &output))
	assert.Equal(t, "the arguments must be "+usage+", in this order.\n", output.String())

	h, dir := testHost(t)
	old := system
	system = h
	t.Cleanup(func() { system = old })
	r := h.request(t, "new\n")
	output.Reset()
	args := []string{"--sha256", r.SHA256, "--mode", "640", "--owner", r.Owner, "--group", r.Group, r.Source, r.Target}
	assert.Equal(t, 0, Main(args, &output))
	assert.Equal(t, "Wrote /etc/app/config, owner "+r.Owner+":"+r.Group+", mode 640.\n", output.String())
	assert.Equal(t, "new\n", files(t, dir)["config"])
}

// TestInstallFinishesAfterTerminationSignals runs installs in a child process
// that is sent signals all the time after its first install.
func TestInstallFinishesAfterTerminationSignals(t *testing.T) {
	const variable = "FILEINSTALL_TEST_ROOT"
	const content = "new\n"
	if root := os.Getenv(variable); root != "" {
		h := newTestHost(root)
		request := h.request(t, content)
		if err := h.install(request); err != nil {
			t.Fatal(err)
		}
		_, _ = os.Stdout.WriteString("ready\n")
		for range 200 {
			if err := h.install(request); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	h, dir := testHost(t)
	executable, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(executable, "-test.run=^TestInstallFinishesAfterTerminationSignals$")
	cmd.Env = append(os.Environ(), variable+"="+h.root)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	_, err = io.ReadFull(stdout, make([]byte, len("ready\n")))
	require.NoError(t, err)
	finished := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, stdout); close(finished) }()
	for sending := true; sending; {
		select {
		case <-finished:
			sending = false
		case <-time.After(time.Millisecond):
			for _, sig := range []os.Signal{unix.SIGTERM, unix.SIGHUP, unix.SIGINT, unix.SIGQUIT, unix.SIGTSTP, unix.SIGUSR1} {
				_ = cmd.Process.Signal(sig)
			}
		}
	}
	require.NoError(t, cmd.Wait())
	assert.Equal(t, map[string]string{"config": content}, files(t, dir))
}
