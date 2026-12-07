package utils

import (
	"bytes"
	"context"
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
