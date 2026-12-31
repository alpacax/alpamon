//go:build !windows

package transferio

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	oldContent = "the content before the transfer"
	newContent = "new"
)

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// existingFile returns a private file with a second link, and a check that both
// names still lead to the same inode and hold want, with nothing left beside them.
func existingFile(t *testing.T) (string, func(want string)) {
	t.Helper()
	dir := t.TempDir()
	path, link := filepath.Join(dir, "file"), filepath.Join(dir, "link")
	require.NoError(t, os.WriteFile(path, []byte(oldContent), 0600))
	require.NoError(t, os.Link(path, link))
	before, err := os.Stat(path)
	require.NoError(t, err)
	return path, func(want string) {
		t.Helper()
		for _, name := range []string{path, link} {
			after, err := os.Stat(name)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after))
			assert.Equal(t, before.Mode(), after.Mode())
			content, err := os.ReadFile(name)
			require.NoError(t, err)
			assert.Equal(t, want, string(content))
		}
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Len(t, entries, 2, "a temporary file was left behind")
	}
}

// fileWithBlocks returns a synced file of 1 MiB and the bytes it takes on disk.
func fileWithBlocks(t *testing.T) (*os.File, int64) {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "file"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() })
	_, err = file.Write(bytes.Repeat([]byte("content "), 1<<17))
	require.NoError(t, err)
	require.NoError(t, file.Sync())
	info, err := file.Stat()
	require.NoError(t, err)
	return file, info.Sys().(*syscall.Stat_t).Blocks * 512
}

func stubWritableSpace(t *testing.T, free uint64) {
	t.Helper()
	original := writableSpace
	t.Cleanup(func() { writableSpace = original })
	writableSpace = func(string) (uint64, error) { return free, nil }
}

func TestSizedWriteReplacesTheContentOfAnExistingFile(t *testing.T) {
	path, check := existingFile(t)
	require.NoError(t, WriteFile(t.Context(), path, ".temporary", true, int64(len(newContent)), strings.NewReader(newContent), nil, io.Discard))
	check(newContent)
}

func TestSizedWriteKeepsAnExistingFileUntilTheSourceEnds(t *testing.T) {
	broken := errors.New("source failed")
	source := func() io.Reader { return io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(broken)) }

	path, check := existingFile(t)
	require.ErrorIs(t, WriteFile(t.Context(), path, ".temporary", true, 100, source(), nil, io.Discard), broken)
	check(oldContent)

	ctx, cancel := context.WithCancel(t.Context())
	canceled := io.MultiReader(strings.NewReader("partial"), readerFunc(func([]byte) (int, error) {
		cancel()
		return 0, io.EOF
	}))
	require.ErrorIs(t, WriteFile(ctx, path, ".temporary", true, 7, canceled, nil, io.Discard), context.Canceled)
	check(oldContent)
}

func TestReplaceWorkerWaitsForTheCommitByte(t *testing.T) {
	for _, tc := range []struct {
		name, commit, want string
		code               int
	}{
		{"committed", string(rune(WriteWorkerReplacing)), newContent, 0},
		{"canceled", "", oldContent, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, check := existingFile(t)
			var ready, status bytes.Buffer
			code := RunWriteWorker(path, ".temporary", true, int64(len(newContent)), strings.NewReader(newContent), strings.NewReader(tc.commit), &ready, &status)
			assert.Equal(t, tc.code, code, status.String())
			assert.Equal(t, byte(WriteWorkerReplacing), ready.Bytes()[0])
			check(tc.want)
		})
	}
}

func TestSizedWriteChecksTheSpaceBeforeReading(t *testing.T) {
	stubWritableSpace(t, 99)
	unread := iotest.ErrReader(errors.New("the source was read"))

	path, check := existingFile(t)
	require.ErrorContains(t, WriteFile(t.Context(), path, ".temporary", true, 100, unread, nil, io.Discard), "not enough free space")
	check(oldContent)

	fresh := filepath.Join(t.TempDir(), "file")
	require.ErrorContains(t, WriteFile(t.Context(), fresh, ".temporary", false, 100, unread, nil, io.Discard), "not enough free space")
	_, err := os.Lstat(fresh)
	require.ErrorIs(t, err, os.ErrNotExist)

	require.NoError(t, WriteFile(t.Context(), fresh, ".temporary", false, 99, strings.NewReader(newContent), nil, io.Discard))
	require.NoError(t, WriteFile(t.Context(), fresh, ".temporary", true, 0, strings.NewReader(newContent), nil, io.Discard), "a write of unknown size is not checked")
}

func TestReplacingNeedsRoomForBothCopies(t *testing.T) {
	path, check := existingFile(t)
	const size = 10 << 20
	unread := iotest.ErrReader(errors.New("the source was read"))
	stubWritableSpace(t, size*3/2)
	require.ErrorContains(t, WriteFile(t.Context(), path, ".temporary", true, size, unread, nil, io.Discard), "not enough free space")
	check(oldContent)
	stubWritableSpace(t, size*2)
	require.ErrorContains(t, WriteFile(t.Context(), path, ".temporary", true, size, unread, nil, io.Discard), "the source was read")
	check(oldContent)
}

func TestReplaceSpaceIsTheVolumesOwn(t *testing.T) {
	file, _ := fileWithBlocks(t)
	require.NoError(t, checkReplaceSpace(file, 1))
	free, err := WritableSpace(filepath.Dir(file.Name()))
	require.NoError(t, err)
	if free > 1<<62 {
		t.Skip("this volume has no limit")
	}
	require.ErrorContains(t, checkReplaceSpace(file, 1<<62), "not enough free space")
}

func TestSizedWriteFallsBackToWritingInPlace(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can create files in any directory")
	}
	path, check := existingFile(t)
	dir := filepath.Dir(path)
	require.NoError(t, os.Chmod(dir, 0555))
	t.Cleanup(func() { _ = os.Chmod(dir, 0755) })
	require.NoError(t, WriteFile(t.Context(), path, ".temporary", true, int64(len(newContent)), strings.NewReader(newContent), nil, io.Discard))
	check(newContent)

	broken := errors.New("source failed")
	err := WriteFile(t.Context(), path, ".temporary", true, 100, iotest.ErrReader(broken), nil, io.Discard)
	require.ErrorIs(t, err, broken)
	require.ErrorContains(t, err, DamageWarning)
}

func TestSizedWriteRejectsWhatIsNotAFile(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0600))
	require.Error(t, WriteFile(t.Context(), dir, ".temporary", true, 3, strings.NewReader(newContent), nil, io.Discard))
	// With a reader the FIFO opens for writing.
	reader, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)
	defer func() { _ = reader.Close() }()
	require.ErrorContains(t, WriteFile(t.Context(), fifo, ".temporary", true, 3, strings.NewReader(newContent), nil, io.Discard), "not a regular file")
}
