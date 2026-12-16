package utils

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransferZipWindowsGrammar(t *testing.T) {
	for _, name := range []string{"./", "./a.txt", "./d/./b.txt", `d\b.txt`, `.\d\.\b.txt`, "d/"} {
		assert.True(t, validWindowsZipName(name), "%q", name)
	}
	for _, name := range []string{
		"./../a", `d\..\b`, "d/../b", "C:/a", `C:\a`, "C:a", `\\server\share\a`, "//host/a",
		"/a", `\a`, "./a:stream", `d\a.\b`, "./a /b", "a/.. ./b", `d\a~1.txt`, "./nul.txt", "a/\x01b",
	} {
		assert.False(t, validWindowsZipName(name), "%q", name)
	}
}

func TestWindowsZipDirectoryMarker(t *testing.T) {
	entry := &zip.File{FileHeader: zip.FileHeader{Name: `d\`}}
	require.True(t, prepareWindowsMember(entry))
	assert.True(t, entry.FileInfo().IsDir())
	entry.Name = `file\`
	entry.UncompressedSize64 = 1
	assert.False(t, prepareWindowsMember(entry))
}

func TestTransferZipCasePolicy(t *testing.T) {
	dir := t.TempDir()
	x := &transferExtraction{}
	for _, other := range []string{"item", "item/file"} {
		r := &zip.Reader{File: []*zip.File{
			{FileHeader: zip.FileHeader{Name: "Item"}},
			{FileHeader: zip.FileHeader{Name: other}},
		}}
		assert.ErrorIs(t, x.checkMembers(t.Context(), r, dir, zipNamePolicy{foldCase: true}), os.ErrExist)
		assert.NoError(t, x.checkMembers(t.Context(), r, dir, zipNamePolicy{}))
	}
}

func TestTransferZipMemberNames(t *testing.T) {
	dir := t.TempDir()
	x := &transferExtraction{}
	insensitive := zipNamePolicy{normalize: true, foldCase: true}
	sensitive := zipNamePolicy{normalize: true}
	assert.Equal(t, sensitive.key("Résumé"), sensitive.key("Re\u0301sume\u0301"))
	assert.NotEqual(t, sensitive.key("Résumé"), sensitive.key("résumé"))
	assert.NotEqual(t, zipNamePolicy{foldCase: true}.key("Résumé"), zipNamePolicy{foldCase: true}.key("Re\u0301sume\u0301"))
	for _, tc := range []struct{ first, second, reported string }{
		{"Résumé", "RE\u0301SUME\u0301", "RE\u0301SUME\u0301"},
		{"Résumé", "re\u0301sume\u0301/chapter", "Résumé"},
		{"re\u0301sume\u0301/chapter", "Résumé", "Résumé"},
		{"Résumé/one", "RE\u0301SUME\u0301/one", "RE\u0301SUME\u0301/one"},
	} {
		r := &zip.Reader{File: []*zip.File{
			{FileHeader: zip.FileHeader{Name: tc.first}},
			{FileHeader: zip.FileHeader{Name: tc.second}},
		}}
		err := x.checkMembers(t.Context(), r, dir, insensitive)
		assert.ErrorIs(t, err, os.ErrExist)
		assert.ErrorContains(t, err, tc.reported)
		assert.NoError(t, x.checkMembers(t.Context(), r, dir, sensitive))
		assert.Equal(t, tc.first, r.File[0].Name)
		assert.Equal(t, tc.second, r.File[1].Name)
	}
}

func TestTransferZipMemberSpellings(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"./a.txt", "a.txt"},
		{"./d/./b.txt", filepath.Join("d", "b.txt")},
		// A backslash separates components on Windows and is literal on Unix.
		{`d\b.txt`, `d\b.txt`},
	} {
		src, dest := newZipFixture(t, []zipEntry{{name: "./", mode: os.ModeDir | 0755}, {name: tc.name, body: "data"}})
		var status bytes.Buffer
		require.Zero(t, RunExtractWorker(t.Context(), src, dest, &status, nil), status.String())
		got, err := os.ReadFile(filepath.Join(dest, tc.want))
		require.NoError(t, err, tc.name)
		assert.Equal(t, "data", string(got))
	}
}

func TestTransferZipMemberCannotLeaveDestination(t *testing.T) {
	src, dest := newZipFixture(t, []zipEntry{{name: `./d\name/../../outside`, body: "data"}})
	var status bytes.Buffer
	require.Equal(t, 1, RunExtractWorker(t.Context(), src, dest, &status, nil))
	assert.Contains(t, status.String(), "illegal file path in zip")
	_, err := os.Lstat(filepath.Join(filepath.Dir(dest), "outside"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// Start with an empty archive and insert a ZIP64 end record and its locator.
// The declared count deliberately disagrees with the empty directory.
func zip64Tail(t *testing.T, count uint64) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	require.NoError(t, w.SetComment(strings.Repeat("z", 65535)))
	require.NoError(t, w.Close())
	end := buf.Bytes()
	binary.LittleEndian.PutUint16(end[10:], 0xffff)
	record := make([]byte, 56)
	copy(record, "PK\x06\x06")
	binary.LittleEndian.PutUint64(record[4:], 44)
	binary.LittleEndian.PutUint64(record[24:], count)
	binary.LittleEndian.PutUint64(record[32:], count)
	locator := make([]byte, 20)
	copy(locator, "PK\x06\x07")
	binary.LittleEndian.PutUint32(locator[16:], 1)
	return append(append(record, locator...), end...)
}

func TestTransferZipDeclaredCount(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "count.zip")
	require.NoError(t, os.WriteFile(src, zip64Tail(t, maxTransferZipEntries+1), 0600))
	var status bytes.Buffer
	code := RunExtractWorker(t.Context(), src, dir, &status, nil)
	assert.Equal(t, 1, code)
	assert.Contains(t, status.String(), "1000000 entries")
	assert.FileExists(t, src)
}

func TestTransferZipEndRecords(t *testing.T) {
	src, _ := newZipFixture(t, []zipEntry{{name: "a"}, {name: "b"}})
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	count := func(data []byte) uint64 {
		return readZipDirectory(bytes.NewReader(data), int64(len(data))).entries
	}
	assert.Equal(t, uint64(2), count(data))
	assert.Zero(t, count(data[:len(data)-1]))
	assert.Zero(t, count(nil))

	tail := zip64Tail(t, maxTransferZipEntries)
	assert.Equal(t, uint64(maxTransferZipEntries), count(tail))
	assert.Zero(t, count(tail[:len(tail)-1]))
	// A size sentinel can select ZIP64 even when the 16-bit count fits.
	end := tail[56+20:]
	binary.LittleEndian.PutUint16(end[10:], 1)
	binary.LittleEndian.PutUint32(end[12:], 0xffffffff)
	assert.Equal(t, uint64(maxTransferZipEntries), count(tail))
	binary.LittleEndian.PutUint64(tail[56+8:], ^uint64(0))
	assert.Zero(t, count(tail))
	binary.LittleEndian.PutUint32(end[12:], 0)
	binary.LittleEndian.PutUint16(end[10:], 0xffff)
	assert.Equal(t, uint64(0xffff), count(tail))
}

func TestTransferZipUnreadableEndFallsBack(t *testing.T) {
	data := zip64Tail(t, maxTransferZipEntries+1)
	data[0] = 0 // The locator points to an unreadable ZIP64 record.
	_, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.ErrorIs(t, err, zip.ErrFormat)
	dir := t.TempDir()
	src := filepath.Join(dir, "invalid.zip")
	require.NoError(t, os.WriteFile(src, data, 0600))
	var status bytes.Buffer
	// The worker leaves unreadable archives alone, like any ordinary file.
	require.Zero(t, RunExtractWorker(t.Context(), src, dir, &status, nil), status.String())
	assert.FileExists(t, src)
	assert.Empty(t, status.String())
}

func TestTransferZipCountBeforeParsing(t *testing.T) {
	// Repeat only the directory header from a tiny ZIP. Buffer the writes so
	// the fixture uses constant memory and needs no file bodies.
	var sample bytes.Buffer
	w := zip.NewWriter(&sample)
	_, err := w.Create("a")
	require.NoError(t, err)
	require.NoError(t, w.Close())
	data := sample.Bytes()
	end := data[len(data)-22:]
	le := binary.LittleEndian
	header := data[le.Uint32(end[16:]) : len(data)-22]
	f, err := os.Create(filepath.Join(t.TempDir(), "directory.zip"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	output := bufio.NewWriterSize(f, 64<<10)
	const entries = maxTransferZipEntries + 1
	for range entries {
		if _, err := output.Write(header); err != nil {
			require.NoError(t, err)
		}
	}
	le.PutUint16(end[8:], 5)
	le.PutUint16(end[10:], 5)
	le.PutUint32(end[12:], uint32(entries*len(header)))
	le.PutUint32(end[16:], 0)
	_, err = output.Write(end)
	require.NoError(t, err)
	require.NoError(t, output.Flush())
	size, err := f.Seek(0, io.SeekEnd)
	require.NoError(t, err)
	assert.True(t, zipEntriesExceed(f, size, maxTransferZipEntries))
	assert.False(t, zipEntriesExceed(f, size, entries))
	require.NoError(t, f.Close())
	var status bytes.Buffer
	require.Equal(t, 1, RunExtractWorker(t.Context(), f.Name(), filepath.Dir(f.Name()), &status, nil))
	assert.Contains(t, status.String(), "1000000 entries")
	assert.FileExists(t, f.Name())
}

func TestTransferZipLateZip64Record(t *testing.T) {
	// archive/zip follows the locator even when the record is in the comment.
	tail := zip64Tail(t, maxTransferZipEntries+1)
	record, data := tail[:56], tail[56:]
	binary.LittleEndian.PutUint64(data[8:], 20+22)
	copy(data[20+22:], record)
	assert.True(t, zipEntriesExceed(bytes.NewReader(data), int64(len(data)), maxTransferZipEntries))
}

func TestTransferZipDirectoryOffsets(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range []string{"a", "longer.txt"} {
		_, err := w.CreateHeader(&zip.FileHeader{Name: name, Extra: []byte{1, 2, 0, 0}, Comment: "comment"})
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	data := buf.Bytes()
	end := data[len(data)-22:]
	le := binary.LittleEndian
	le.PutUint16(end[10:], 1)
	offset := int(le.Uint32(end[16:]))
	assert.True(t, zipEntriesExceed(bytes.NewReader(data), int64(len(data)), 1))
	prefixed := append([]byte("prefix"), data...)
	assert.True(t, zipEntriesExceed(bytes.NewReader(prefixed), int64(len(prefixed)), 1))
	// A short directory length can put the calculated start beyond the
	// actual first header. The recorded offset still points to the directory.
	le.PutUint32(end[12:], 1)
	assert.True(t, zipEntriesExceed(bytes.NewReader(data), int64(len(data)), 1))
	assert.False(t, zipHeadersExceed(bytes.NewReader(data), int64(offset+46), int64(offset), 0))
	data[offset] = 0
	assert.False(t, zipEntriesExceed(bytes.NewReader(data), int64(len(data)), 1))
}
