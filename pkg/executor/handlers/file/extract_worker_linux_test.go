package file

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractZipAsWithAgentInPrivateDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root agent and a non-root target")
	}
	uid, gid := nobodyIDs(t)
	const fixture = "private-agent-directory"
	if len(os.Args) != 5 || os.Args[4] != fixture {
		private := t.TempDir()
		require.NoError(t, os.Chmod(private, 0700))
		source, err := os.Executable()
		require.NoError(t, err)
		executable := filepath.Join(private, "file.test")
		require.NoError(t, utils.CopyFile(source, executable, false))
		require.NoError(t, os.Chmod(executable, 0755))
		cmd := exec.CommandContext(t.Context(), executable, "-test.run=^"+t.Name()+"$", "-test.v", "--", fixture)
		cmd.Env = []string{}
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		assert.Contains(t, string(output), "--- PASS: "+t.Name())
		return
	}

	dir, err := os.MkdirTemp("/tmp", "alpamon-extract-test-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.NoError(t, os.Chown(dir, uid, gid))
	attr := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}

	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	entry, err := writer.Create("entry.txt")
	require.NoError(t, err)
	const content = "fixture\n"
	_, err = entry.Write([]byte(content))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	src := filepath.Join(dir, "source.zip")
	dst := filepath.Join(dir, "entry.txt")
	require.NoError(t, os.WriteFile(src, archive.Bytes(), 0600))

	// An unreadable archive stands as a download. The worker must leave it alone.
	require.NoError(t, extractZipAs(t.Context(), src, dir, attr, false))
	assert.FileExists(t, src)
	_, err = os.Stat(dst)
	assert.ErrorIs(t, err, os.ErrNotExist)

	require.NoError(t, os.Chmod(src, 0644))
	require.NoError(t, extractZipAs(t.Context(), src, dir, attr, false))
	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	assert.Equal(t, content, string(got))
	info, err := os.Stat(dst)
	require.NoError(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, uint32(uid), stat.Uid)
	assert.Equal(t, uint32(gid), stat.Gid)
	_, err = os.Stat(src)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestWorkersReportProgressOverTheInheritedPipe(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "entry.txt")
	zipped := filepath.Join(dir, "output.zip")
	// An empty source contributes no input bytes to the archive heartbeat.
	require.NoError(t, os.WriteFile(src, nil, 0600))

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	attr := &syscall.SysProcAttr{}
	archiveWatchdog, stopArchive := newIdleWatchdog(ctx, fileIdleTimeout)
	defer stopArchive()
	_, err := createArchiveAs(archiveWatchdog, zipped, []string{src}, false, attr, 0)
	require.NoError(t, err)
	assert.Positive(t, archiveWatchdog.Value(idleWatchdogKey{}).(*idleWatchdog).last.Load())

	const content = "fixture"
	require.NoError(t, os.WriteFile(src, []byte(content), 0600))
	_, err = utils.CreateZipWithProgress(t.Context(), zipped, []string{src}, false, nil)
	require.NoError(t, err)
	extractWatchdog, stopExtract := newIdleWatchdog(ctx, fileIdleTimeout)
	defer stopExtract()
	dest := filepath.Join(dir, "extracted")
	require.NoError(t, extractZipAs(extractWatchdog, zipped, dest, attr, false))
	assert.Positive(t, extractWatchdog.Value(idleWatchdogKey{}).(*idleWatchdog).last.Load())
	got, err := os.ReadFile(filepath.Join(dest, "entry.txt"))
	require.NoError(t, err)
	assert.Equal(t, content, string(got))
}

func TestExtractZipAsOverwrite(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "item")
	zipped := filepath.Join(dir, "payload.zip")
	require.NoError(t, os.WriteFile(source, []byte("replacement"), 0600))
	_, err := utils.CreateZipWithProgress(t.Context(), zipped, []string{source}, false, nil)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(source, []byte("original"), 0600))

	attr := &syscall.SysProcAttr{}
	require.ErrorContains(t, extractZipAs(t.Context(), zipped, dir, attr, false), "already exists")
	got, err := os.ReadFile(source)
	require.NoError(t, err)
	assert.Equal(t, "original", string(got))
	require.NoError(t, extractZipAs(t.Context(), zipped, dir, attr, true))
	got, err = os.ReadFile(source)
	require.NoError(t, err)
	assert.Equal(t, "replacement", string(got))
}
