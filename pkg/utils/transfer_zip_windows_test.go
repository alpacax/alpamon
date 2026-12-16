package utils

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransferZipWindowsNames(t *testing.T) {
	for _, name := range []string{
		"a./file", ".. /file", ".. ./file", "a /file", "a:stream", "CON", "aux.txt", "COM1", "LPT².log",
		"PROGRA~1/file", "a|b", "../file", `a\..\b`, "./d/../b", "./C:/a", `\\server\share\a`, "/a",
		`.\d\a:stream`, `.\d\a.\b`, `.\d\a \b`, `.\d\short~1.txt`, "./d/aux.txt", "./d/\x01a",
	} {
		src, dest := newZipFixture(t, []zipEntry{{name: "first", body: "data"}, {name: name, body: "x"}})
		var status bytes.Buffer
		assert.Equal(t, 1, RunExtractWorker(t.Context(), src, dest, &status, nil), name)
		assert.Contains(t, status.String(), "illegal file path in zip", name)
		entries, err := os.ReadDir(dest)
		require.NoError(t, err)
		assert.Empty(t, entries, name)
	}
}

func TestTransferZipWindowsDirectories(t *testing.T) {
	src, dest := newZipFixture(t, []zipEntry{{name: `empty\`}, {name: `d\`}, {name: `d\file`, body: "data"}})
	var status bytes.Buffer
	require.Zero(t, RunExtractWorker(t.Context(), src, dest, &status, nil), status.String())
	assert.DirExists(t, filepath.Join(dest, "empty"))
	assert.FileExists(t, filepath.Join(dest, "d", "file"))
}

func TestTransferZipJunction(t *testing.T) {
	src, dest := newZipFixture(t, []zipEntry{{name: "first", body: "data"}, {name: "alias/file", body: "new"}})
	require.NoError(t, os.Mkdir(filepath.Join(dest, "target"), 0700))
	cmd := exec.CommandContext(t.Context(), "cmd.exe", "/d", "/c", "mklink", "/j", "alias", "target")
	cmd.Dir = dest
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	var status bytes.Buffer
	assert.Equal(t, 1, RunExtractWorker(t.Context(), src, dest, &status, nil))
	for _, name := range []string{"first", "target/file"} {
		_, err := os.Lstat(filepath.Join(dest, name))
		assert.ErrorIs(t, err, os.ErrNotExist)
	}
}

func TestTransferZipOutputDirectory(t *testing.T) {
	for _, overwrite := range []bool{false, true} {
		dir := t.TempDir()
		dest := filepath.Join(dir, "dest")
		other := filepath.Join(dir, "other")
		require.NoError(t, os.Mkdir(other, 0700))
		require.NoError(t, os.Mkdir(dest, 0700))
		root, err := os.OpenRoot(dest)
		require.NoError(t, err)
		t.Cleanup(func() { _ = root.Close() })
		out := rootedOutput(&transferExtraction{overwrite: overwrite}, root)
		require.NoError(t, out.mkdirAllInside(make(extractionDirs), ".", "child", "child"))
		require.NoError(t, os.Remove(filepath.Join(dest, "child")))
		cmd := exec.CommandContext(t.Context(), "cmd.exe", "/d", "/c", "mklink", "/j", "child", `..\other`)
		cmd.Dir = dest
		log, err := cmd.CombinedOutput()
		require.NoError(t, err, string(log))
		f, err := out.openOutput(filepath.Join("child", "file"), 0600)
		if f != nil {
			_ = f.Close()
		}
		assert.Error(t, err)
		assert.Error(t, out.symlink("file", filepath.Join("child", "link")))
		for _, name := range []string{"file", "link"} {
			_, err = os.Lstat(filepath.Join(other, name))
			assert.ErrorIs(t, err, os.ErrNotExist)
		}
	}
}

func TestTransferZipCaseCollision(t *testing.T) {
	src, dest := newZipFixture(t, []zipEntry{{name: "Item", body: "one"}, {name: "item", body: "two"}})
	var status bytes.Buffer
	require.Equal(t, 1, RunExtractWorker(t.Context(), src, dest, &status, nil))
	assert.Contains(t, status.String(), "duplicate")
	entries, err := os.ReadDir(dest)
	require.NoError(t, err)
	assert.Empty(t, entries)
}
