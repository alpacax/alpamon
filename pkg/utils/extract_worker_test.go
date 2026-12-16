package utils

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunExtractWorker_ExtractsIntoTheDestination(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "payload.zip")
	writeEntryZip(t, zipPath, []zipEntry{{name: "a.txt", body: "aaa"}, {name: "sub/b.txt", body: "bbb"}})

	dest := filepath.Join(dir, "out")
	require.NoError(t, os.MkdirAll(dest, 0755))
	var status bytes.Buffer

	code := RunExtractWorker(t.Context(), zipPath, dest, &status, nil)

	require.Zero(t, code, status.String())
	content, err := os.ReadFile(filepath.Join(dest, "sub", "b.txt"))
	require.NoError(t, err)
	assert.Equal(t, "bbb", string(content))
}

func TestRunExtractWorker_RemovesTheSourceAfterExtracting(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "payload.zip")
	writeEntryZip(t, zipPath, []zipEntry{{name: "a.txt", body: "aaa"}})

	dest := filepath.Join(dir, "out")
	require.NoError(t, os.MkdirAll(dest, 0755))
	var status bytes.Buffer

	// The worker owns the cleanup, so the agent never unlinks a path the
	// requesting user controls.
	require.Zero(t, RunExtractWorker(t.Context(), zipPath, dest, &status, nil), status.String())

	_, err := os.Stat(zipPath)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestRunExtractWorker_LeavesANonZipAlone(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.txt")
	require.NoError(t, os.WriteFile(plain, []byte("not a zip"), 0644))

	dest := filepath.Join(dir, "out")
	require.NoError(t, os.MkdirAll(dest, 0755))
	var status bytes.Buffer

	// Not being an archive is not a failure: the download stands and nothing
	// is extracted, so the source must survive.
	code := RunExtractWorker(t.Context(), plain, dest, &status, nil)

	assert.Zero(t, code)
	assert.FileExists(t, plain)
	entries, err := os.ReadDir(dest)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestRunExtractWorker_TreatsAnUnopenableSourceAsNotAnArchive(t *testing.T) {
	dir := t.TempDir()
	var status bytes.Buffer

	// A path the worker cannot open is indistinguishable from "not an
	// archive" and must not extract anything.
	code := RunExtractWorker(t.Context(), filepath.Join(dir, "missing.zip"), dir, &status, nil)

	assert.Zero(t, code)
}

func TestRunExtractWorker_RejectsZipSlip(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "evil.zip")
	writeEntryZip(t, zipPath, []zipEntry{{name: "../escaped.txt", body: "x"}})

	dest := filepath.Join(dir, "out")
	require.NoError(t, os.MkdirAll(dest, 0755))
	var status bytes.Buffer

	code := RunExtractWorker(t.Context(), zipPath, dest, &status, nil)

	assert.Equal(t, 1, code)
	assert.Contains(t, status.String(), "illegal file path in zip")
	assert.NoFileExists(t, filepath.Join(dir, "escaped.txt"))
	// A refused archive is not cleaned up; the operator can still inspect it.
	assert.FileExists(t, zipPath)
}

func TestRunExtractWorker_StatusCarriesNoRawControlByte(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "esc.zip")
	// Past NAME_MAX everywhere, so every platform raises a real *os.PathError.
	name := strings.Repeat("a", 300) + "\x9b[2J.txt"
	writeEntryZip(t, zipPath, []zipEntry{{name: name, body: "x"}})

	dest := filepath.Join(dir, "out")
	require.NoError(t, os.MkdirAll(dest, 0755))
	var status bytes.Buffer

	code := RunExtractWorker(t.Context(), zipPath, dest, &status, nil)

	assert.Equal(t, 1, code)
	assert.NotContains(t, status.String(), "\x9b")
	assert.Contains(t, status.String(), `\x9b`)
}

func TestRunExtractWorker_StopsAfterCancellation(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "payload.zip")
	first := strings.Repeat("a", 128<<10)
	firstSource := filepath.Join(dir, "a.txt")
	secondSource := filepath.Join(dir, "b.txt")
	require.NoError(t, os.WriteFile(firstSource, []byte(first), 0600))
	require.NoError(t, os.WriteFile(secondSource, []byte("bbb"), 0600))
	// The compressed entry fits in one input read, while writing it takes multiple chunks.
	_, err := CreateZipWithProgress(t.Context(), zipPath, []string{firstSource, secondSource}, false, nil)
	require.NoError(t, err)
	dest := filepath.Join(dir, "out")
	firstPath := filepath.Join(dest, "a.txt")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var status bytes.Buffer

	code := RunExtractWorker(ctx, zipPath, dest, &status, func(n int) {
		// Input reads can report progress before any output has reached disk.
		if info, err := os.Stat(firstPath); n > 0 && err == nil && info.Size() > 0 {
			cancel()
		}
	})

	assert.Equal(t, 1, code)
	assert.Contains(t, status.String(), context.Canceled.Error())
	assert.FileExists(t, zipPath)
	info, err := os.Stat(firstPath)
	require.NoError(t, err)
	assert.Positive(t, info.Size())
	assert.Less(t, info.Size(), int64(len(first)))
	_, err = os.Stat(filepath.Join(dest, "b.txt"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestTransferZipSource(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source.zip")
	writeEntryZip(t, src, []zipEntry{{name: "first", body: "one"}, {name: "source.zip", body: "two"}})
	before, err := os.ReadFile(src)
	require.NoError(t, err)
	var status bytes.Buffer
	assert.Equal(t, 1, RunExtractWorker(t.Context(), src, dir, &status, nil))
	assert.Contains(t, status.String(), "source archive")
	got, err := os.ReadFile(src)
	require.NoError(t, err)
	assert.Equal(t, before, got)
	_, err = os.Lstat(filepath.Join(dir, "first"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestTransferZipDeclaredSize(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "large.zip")
	f, err := os.Create(src)
	require.NoError(t, err)
	w := zip.NewWriter(f)
	_, err = w.CreateRaw(&zip.FileHeader{Name: "large", UncompressedSize64: 50<<30 + 1})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.NoError(t, f.Close())

	var status bytes.Buffer
	require.Equal(t, 1, RunExtractWorker(t.Context(), src, dir, &status, nil))
	assert.Contains(t, status.String(), "expanded size")
	_, err = os.Lstat(filepath.Join(dir, "large"))
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.FileExists(t, src)
}

func TestTransferZipLimits(t *testing.T) {
	assert.Equal(t, 1_000_000, maxTransferZipEntries)
	assert.Equal(t, uint64(50<<30), uint64(maxTransferZipBytes))
	files := []*zip.File{{}, {}, {}}
	files[0].SetMode(os.ModeDir | 0755)
	files[1].UncompressedSize64 = 3
	files[2].SetMode(os.ModeSymlink | 0777)
	files[2].UncompressedSize64 = 2
	assert.NoError(t, checkZipLimits(t.Context(), files, 3, 5, 5))
	assert.ErrorContains(t, checkZipLimits(t.Context(), files, 2, 5, 5), "entries")
	assert.ErrorIs(t, checkZipLimits(t.Context(), files, 3, 4, 5), errExpandedSize)
	assert.ErrorContains(t, checkZipLimits(t.Context(), files, 3, 5, 4), "free space")
	files[2].UncompressedSize64 = ^uint64(0)
	assert.ErrorIs(t, checkZipLimits(t.Context(), files, 3, 5, 5), errExpandedSize)

	for _, extra := range []string{"", "x"} {
		policy := &transferExtraction{remaining: 5}
		var dst bytes.Buffer
		_, err := io.Copy(&dst, policy.reader(strings.NewReader("abc")))
		require.NoError(t, err)
		_, err = io.Copy(&dst, policy.reader(strings.NewReader("de"+extra)))
		if extra == "" {
			assert.NoError(t, err)
		} else {
			assert.ErrorIs(t, err, errExpandedSize)
		}
		assert.Equal(t, "abcde", dst.String())
		assert.Zero(t, policy.remaining)
	}
}

func TestTransferZipSourceHardLink(t *testing.T) {
	src, dest := newZipFixture(t, []zipEntry{{name: "alias", body: "x"}})
	require.NoError(t, os.Link(src, filepath.Join(dest, "alias")))
	var status bytes.Buffer
	require.Equal(t, 1, RunExtractWorker(t.Context(), src, dest, &status, nil))
	assert.Contains(t, status.String(), "source archive")
	assert.FileExists(t, src)
}

func TestTransferZipNoOverwrite(t *testing.T) {
	for _, link := range []bool{false, true} {
		src, dest := newZipFixture(t, []zipEntry{
			{name: "sub/first", body: "new"},
			{name: "existing", body: "new", isLink: link},
		})
		target := filepath.Join(dest, "existing")
		require.NoError(t, os.WriteFile(target, []byte("original"), 0600))
		var status bytes.Buffer
		assert.Equal(t, 1, RunExtractWorker(t.Context(), src, dest, &status, nil))
		assert.Contains(t, status.String(), "already exists")
		got, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, "original", string(got))
		_, err = os.Lstat(filepath.Join(dest, "sub"))
		assert.ErrorIs(t, err, os.ErrNotExist)
		assert.FileExists(t, src)
	}
}

func TestTransferZipExplicitReplace(t *testing.T) {
	src, dest := newZipFixture(t, []zipEntry{{name: "item", body: "new"}})
	target := filepath.Join(dest, "item")
	require.NoError(t, os.WriteFile(target, []byte("old"), 0600))
	var status bytes.Buffer
	require.Zero(t, RunExtractWorkerWithOverwrite(t.Context(), src, dest, &status, nil, true), status.String())
	got, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
	_, err = os.Stat(src)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestTransferZipSourceWithOverwrite(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "archive.zip")
	writeEntryZip(t, src, []zipEntry{{name: "archive.zip", body: "new"}})
	before, err := os.ReadFile(src)
	require.NoError(t, err)
	var status bytes.Buffer
	assert.Equal(t, 1, RunExtractWorkerWithOverwrite(t.Context(), src, dir, &status, nil, true))
	assert.Contains(t, status.String(), "source archive")
	got, err := os.ReadFile(src)
	require.NoError(t, err)
	assert.Equal(t, before, got)
}

func TestTransferZipDuplicate(t *testing.T) {
	for _, names := range [][2]string{{"item", "item"}, {"item", "item/child"}, {"item/child", "item"}} {
		src, dest := newZipFixture(t, []zipEntry{{name: names[0], body: "one"}, {name: names[1], body: "two"}})
		var status bytes.Buffer
		require.Equal(t, 1, RunExtractWorker(t.Context(), src, dest, &status, nil))
		assert.Contains(t, status.String(), "duplicate")
		entries, err := os.ReadDir(dest)
		require.NoError(t, err)
		assert.Empty(t, entries, names)
	}
}

func TestTransferZipConcurrentCreate(t *testing.T) {
	for _, link := range []bool{false, true} {
		src, dest := newZipFixture(t, []zipEntry{{name: "first", body: "data"}, {name: "second", body: "first", isLink: link}})
		target := filepath.Join(dest, "second")
		var status bytes.Buffer
		created := false
		code := RunExtractWorker(t.Context(), src, dest, &status, func(n int) {
			if n != 0 || created {
				return
			}
			// The first file is complete, so this creation follows preflight.
			require.NoError(t, os.WriteFile(target, []byte("other writer"), 0600))
			created = true
		})
		require.True(t, created)
		assert.Equal(t, 1, code, status.String())
		if link {
			assert.Contains(t, status.String(), `failed to restore link "second":`)
		}
		got, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, "other writer", string(got))
	}
}

func TestTransferZipReplacementIdentity(t *testing.T) {
	src, dest := newZipFixture(t, []zipEntry{{name: "item", body: "new"}})
	before, err := os.ReadFile(src)
	require.NoError(t, err)
	info, err := os.Stat(src)
	require.NoError(t, err)
	reader, err := zip.NewReader(bytes.NewReader(before), int64(len(before)))
	require.NoError(t, err)
	x := &transferExtraction{source: info, overwrite: true, remaining: maxTransferZipBytes}
	require.NoError(t, x.preflight(t.Context(), reader, dest))
	path := filepath.Join(dest, "item")
	require.NoError(t, os.Link(src, path))
	root, err := os.OpenRoot(dest)
	require.NoError(t, err)
	defer func() { _ = root.Close() }()
	for out, name := range map[*extractionOutput]string{localOutput(x): path, rootedOutput(x, root): "item"} {
		f, err := out.openOutput(name, 0600)
		if f != nil {
			_ = f.Close()
		}
		assert.ErrorContains(t, err, "source archive")
	}
	got, err := os.ReadFile(src)
	require.NoError(t, err)
	assert.Equal(t, before, got)
}
