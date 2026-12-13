package file

import (
	"archive/zip"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == extractWorkerCommand {
		os.Exit(utils.RunExtractWorker(os.Args[2], os.Args[3], os.Stderr))
	}
	os.Exit(m.Run())
}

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
	require.NoError(t, extractZipAs(t.Context(), src, dir, attr))
	assert.FileExists(t, src)
	_, err = os.Stat(dst)
	assert.ErrorIs(t, err, os.ErrNotExist)

	require.NoError(t, os.Chmod(src, 0644))
	require.NoError(t, extractZipAs(t.Context(), src, dir, attr))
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
