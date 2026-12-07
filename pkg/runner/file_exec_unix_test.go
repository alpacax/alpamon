//go:build !windows

package runner

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"golang.org/x/sys/unix"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == "file-entrypoint" && os.Args[2] == "--" {
		if err := RunFileEntrypointWorker(os.Stdout, os.Stderr, os.Args[3]); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestPrepareFileCommand_RefusesDifferentAccountWhenNonRoot(t *testing.T) {
	skipIfNoVerifiedFileExec(t)
	if os.Geteuid() == 0 {
		t.Skip("the root agent can use the requested account")
	}
	content := []byte("printf 'fixture\\n'\n")
	path := writeScript(t, content)
	cr := &CommandRunner{command: fileCommand(t, "", path, "/bin/sh", nil, digestOf(content))}
	cr.command.User = "root"

	args, refusal := cr.prepareFileCommand(t.Context())

	if args != nil {
		t.Cleanup(func() { _ = args.VerifiedFile.Close() })
	}
	require.NotNil(t, refusal)
	assert.Equal(t, FileOpenFailedCode, refusal.code)
	assert.ErrorContains(t, refusal.err, "cannot read the entrypoint as root")
}

func TestFileEntrypointHonorsReadPermissionsWhenRootOrNonRoot(t *testing.T) {
	base := t.TempDir()
	executable, err := os.Executable()
	require.NoError(t, err)
	attr := &syscall.SysProcAttr{}
	mode := os.FileMode(0000)
	if os.Geteuid() == 0 {
		base = makeWorkerTestDirectory(t)
		executable = copyWorkerTestExecutable(t, base, executable)
		uid, gid := lookupNobodyIDs(t)
		attr.Credential = &syscall.Credential{Uid: uid, Gid: gid}
		mode = 0600
	}

	path := filepath.Join(base, "entrypoint")
	content := []byte("printf 'fixture\\n'\n")
	require.NoError(t, os.WriteFile(path, content, mode))
	var output bytes.Buffer
	require.ErrorContains(t, copyFileEntrypointWorker(t.Context(), &output, executable, path, "test account", attr), "permission denied")
	assert.Empty(t, output.Bytes())

	require.NoError(t, os.Chmod(path, 0644))
	require.NoError(t, copyFileEntrypointWorker(t.Context(), &output, executable, path, "test account", attr))
	assert.Equal(t, content, output.Bytes())
}

func TestFileEntrypointWorkerReportsFileErrors(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)
	dir := t.TempDir()
	loop := filepath.Join(dir, "loop")
	require.NoError(t, os.Symlink("loop", loop))
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0600))
	for _, tt := range []struct {
		path string
		want string
	}{
		{filepath.Join(dir, "missing"), "no such file or directory"},
		{dir, "not a regular file"},
		{loop, unix.ELOOP.Error()},
		{filepath.Join(file, "script"), unix.ENOTDIR.Error()},
	} {
		var output bytes.Buffer
		err := copyFileEntrypointWorker(t.Context(), &output, executable, tt.path, "test account", &syscall.SysProcAttr{})
		assert.ErrorContains(t, err, tt.want)
		assert.Empty(t, output.Bytes())
	}
}

func TestPrepareFileCommandWithAgentInPrivateDirectory(t *testing.T) {
	skipIfNoVerifiedFileExec(t)
	if os.Geteuid() != 0 {
		t.Skip("requires a root agent and a non-root target")
	}
	_, gid := lookupNobodyIDs(t)
	const fixture = "private-agent-directory"
	if len(os.Args) != 6 || os.Args[4] != fixture {
		base := makeWorkerTestDirectory(t)
		private := filepath.Join(base, "agent")
		require.NoError(t, os.Mkdir(private, 0700))
		executable, err := os.Executable()
		require.NoError(t, err)
		executable = copyWorkerTestExecutable(t, private, executable)
		cmd := exec.CommandContext(t.Context(), executable, "-test.run=^"+t.Name()+"$", "-test.v", "--", fixture, base)
		cmd.Env = []string{}
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		assert.Contains(t, string(output), "--- PASS: "+t.Name())
		return
	}

	group, err := user.LookupGroupId(fmt.Sprint(gid))
	require.NoError(t, err)
	path := filepath.Join(os.Args[5], "script")
	content := []byte("printf 'fixture\\n'\n")
	require.NoError(t, os.WriteFile(path, content, 0644))
	cr := &CommandRunner{command: fileCommand(t, "", path, "/bin/sh", nil, digestOf(content))}
	cr.command.User = "nobody"
	cr.command.Group = group.Name

	args, refusal := cr.prepareFileCommand(t.Context())
	require.Nil(t, refusal, "%v", refusal)
	require.NotNil(t, args)
	t.Cleanup(func() { _ = args.VerifiedFile.Close() })
	assert.Equal(t, "fixture\n", runVerifiedFile(t, args.VerifiedFile))

	require.NoError(t, os.Chmod(path, 0600))
	deniedArgs, refusal := cr.prepareFileCommand(t.Context())
	require.NotNil(t, refusal)
	assert.Nil(t, deniedArgs)
	assert.Equal(t, FileOpenFailedCode, refusal.code)
	assert.ErrorContains(t, refusal.err, "permission denied")
}

func TestFileEntrypointStderrAcceptsOnlyACompleteReason(t *testing.T) {
	for _, tt := range []struct {
		name   string
		chunks []string
		reason string
	}{
		{"complete reason", []string{"permission ", "denied\n"}, "permission denied"},
		{"errno", []string{fmt.Sprintf("errno %d\n", unix.ENOTDIR)}, unix.ENOTDIR.Error()},
		{"malformed errno", []string{"errno -1\n"}, ""},
		{"partial reason", []string{"permission denied"}, ""},
		{"extra line", []string{"permission denied\n", "fixture diagnostic\n"}, ""},
		{"extra text", []string{"fixture: permission denied\n"}, ""},
		{"oversized output", []string{strings.Repeat("x", 1024), "permission denied\n"}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stderr fileEntrypointStderr
			for _, chunk := range tt.chunks {
				n, err := stderr.Write([]byte(chunk))
				require.NoError(t, err)
				assert.Equal(t, len(chunk), n)
			}
			assert.Equal(t, tt.reason, stderr.reason())
		})
	}
}

// runVerifiedFile executes the copy openVerifiedFile returned, the way the
// executor does: inherited at VerifiedFileChildFD and named by its descriptor
// path, never by the path it came from.
func runVerifiedFile(t *testing.T, sealed *os.File) string {
	t.Helper()

	fdPath, err := common.VerifiedFilePath()
	require.NoError(t, err)

	cmd := exec.Command("/bin/sh", fdPath)
	cmd.ExtraFiles = []*os.File{sealed}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "output was %q", string(out))

	return string(out)
}

// runPath executes the script the path currently names, as a control for what
// a path-based implementation would have run.
func runPath(t *testing.T, path string) string {
	t.Helper()

	out, err := exec.Command("/bin/sh", path).CombinedOutput()
	require.NoError(t, err, "output was %q", string(out))

	return string(out)
}

// TestOpenVerifiedFile_InPlaceRewriteExecutesVerifiedBytes is the end-to-end
// form of the case the sealed copy closes: the requester rewrites its own file
// in place after the digest matched, and the child still runs what was
// approved. The control at the end proves the rewrite really landed, so the
// test cannot pass by the rewrite silently failing.
func TestOpenVerifiedFile_InPlaceRewriteExecutesVerifiedBytes(t *testing.T) {
	skipIfNoVerifiedFileExec(t)

	original := []byte("printf 'ORIGINAL\\n'\n")
	rewritten := []byte("printf 'REWRITE!\\n'\n")
	require.Len(t, rewritten, len(original))

	path := filepath.Join(t.TempDir(), "deploy.sh")
	require.NoError(t, os.WriteFile(path, original, 0o700))

	sealed, err := openVerifiedFile(path, hexDigest(original))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sealed.Close() })

	rewriteInPlace(t, path, rewritten)

	assert.Equal(t, "ORIGINAL\n", runVerifiedFile(t, sealed),
		"the executed bytes must be the verified ones")
	require.Equal(t, "REWRITE!\n", runPath(t, path),
		"the in-place rewrite must be live or this test proves nothing")
}

// The replace-at-the-path case, end to end through the same production path.
func TestOpenVerifiedFile_SwapExecutesVerifiedBytes(t *testing.T) {
	skipIfNoVerifiedFileExec(t)

	dir := t.TempDir()
	path := filepath.Join(dir, "deploy.sh")
	original := []byte("printf 'ORIGINAL\\n'\n")
	require.NoError(t, os.WriteFile(path, original, 0o700))

	sealed, err := openVerifiedFile(path, hexDigest(original))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sealed.Close() })

	decoy := filepath.Join(dir, "decoy.sh")
	require.NoError(t, os.WriteFile(decoy, []byte("printf 'SWAPPED\\n'\n"), 0o700))
	require.NoError(t, os.Rename(decoy, path))

	assert.Equal(t, "ORIGINAL\n", runVerifiedFile(t, sealed))
	require.Equal(t, "SWAPPED\n", runPath(t, path),
		"the swap must be live or this test proves nothing")
}

// Deleting the original entirely leaves the approved bytes runnable: the copy
// never depended on the path.
func TestOpenVerifiedFile_SurvivesDeletionOfTheOriginal(t *testing.T) {
	skipIfNoVerifiedFileExec(t)

	original := []byte("printf 'ORIGINAL\\n'\n")
	path := filepath.Join(t.TempDir(), "deploy.sh")
	require.NoError(t, os.WriteFile(path, original, 0o700))

	sealed, err := openVerifiedFile(path, hexDigest(original))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sealed.Close() })

	require.NoError(t, os.Remove(path))

	assert.Equal(t, "ORIGINAL\n", runVerifiedFile(t, sealed))
}

// A refusal is reported to the requester as the command result, and the
// requester chose the path. Returning what the file hashed to would make the
// refusal itself a disclosure: the assessor judges the submitted content, so a
// benign script paired with a path like /etc/shadow auto-approves, mismatches,
// and hands back the digest of a file the requester may not read.
func TestOpenVerifiedFile_MismatchNeverReportsTheObservedDigest(t *testing.T) {
	secret := []byte("root-only secret\n")
	path := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(path, secret, 0o600))
	observed := fmt.Sprintf("%x", sha256.Sum256(secret))
	approved := strings.Repeat("b", 64)

	_, err := openVerifiedFile(path, approved)

	require.Error(t, err)
	require.ErrorIs(t, err, errHashMismatch)
	assert.NotContains(t, err.Error(), observed,
		"the refusal must not disclose what the file hashed to")
	// The expected digest came from the requester, so echoing it tells them
	// nothing they did not already send.
	assert.Contains(t, err.Error(), approved)
}

// The operator still needs the real value to diagnose a genuine mismatch; it
// travels on the error type for the local log rather than in Error().
func TestHashMismatchError_CarriesTheObservedDigestForTheLog(t *testing.T) {
	secret := []byte("root-only secret\n")
	path := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(path, secret, 0o600))
	observed := fmt.Sprintf("%x", sha256.Sum256(secret))

	_, err := openVerifiedFile(path, strings.Repeat("b", 64))

	var mismatch *hashMismatchError
	require.ErrorAs(t, err, &mismatch)
	assert.Equal(t, observed, mismatch.Observed())
}

// A read-only open of a FIFO blocks until a writer appears, and this runs
// before dispatcher.Execute so no ShellTimeout deadline covers it. Without the
// non-blocking open a requester could mkfifo a path in its own account and park
// the runner goroutine forever, one leaked goroutine and descriptor per
// attempt. This test hangs rather than fails if that regresses, so it carries
// its own deadline.
func TestOpenVerifiedFile_FifoRefusedWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	require.NoError(t, unix.Mkfifo(path, 0o600))

	done := make(chan error, 1)
	go func() {
		_, err := openVerifiedFile(path, strings.Repeat("a", 64))
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err)
		assert.NotErrorIs(t, err, errHashMismatch,
			"a fifo must be refused as a non-regular file, never hashed")
	case <-time.After(5 * time.Second):
		t.Fatal("openVerifiedFile blocked on a fifo; the open is not O_NONBLOCK")
	}
}

// A symlink resolves to its target, so what gets hashed and sealed is the
// target's bytes. Swapping the link afterwards cannot reach the sealed copy —
// the same property the rename test proves for the path, stated for links
// because "non-regular" in the refusal test only demonstrates a directory.
func TestOpenVerifiedFile_SymlinkIsResolvedThenSealed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.sh")
	link := filepath.Join(dir, "link.sh")
	body := []byte("printf 'ORIGINAL\\n'\n")
	require.NoError(t, os.WriteFile(target, body, 0o700))
	require.NoError(t, os.Symlink(target, link))
	digest := fmt.Sprintf("%x", sha256.Sum256(body))

	sealed, err := openVerifiedFile(link, digest)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sealed.Close() })

	// Repoint the link at different content; the sealed copy is unaffected.
	other := filepath.Join(dir, "other.sh")
	require.NoError(t, os.WriteFile(other, []byte("printf 'SWAPPED\\n'\n"), 0o700))
	require.NoError(t, os.Remove(link))
	require.NoError(t, os.Symlink(other, link))

	got, err := io.ReadAll(sealed)
	require.NoError(t, err)
	assert.Equal(t, body, got)
}
