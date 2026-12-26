//go:build !windows

package file

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestSizedWriteThroughTheWorker(t *testing.T) {
	const original, replacement = "original", "replacement"
	broken := errors.New("digest mismatch")
	for _, tc := range []struct {
		name   string
		exists bool
		src    func(cancel func()) io.Reader
		want   string
		err    error
	}{
		{"new file", false, func(func()) io.Reader { return strings.NewReader(replacement) }, replacement, nil},
		{"existing file", true, func(func()) io.Reader { return strings.NewReader(replacement) }, replacement, nil},
		{"source fails", true, func(func()) io.Reader { return iotest.ErrReader(broken) }, original, broken},
		{"canceled at the end", true, func(cancel func()) io.Reader {
			return io.MultiReader(strings.NewReader(replacement), transferReaderFunc(func([]byte) (int, error) { cancel(); return 0, io.EOF }))
		}, original, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "file")
			if tc.exists {
				require.NoError(t, os.WriteFile(path, []byte(original), 0600))
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			err := writeSizedFileAs(ctx, path, tc.src(cancel), &syscall.SysProcAttr{}, true, int64(len(replacement)))
			require.ErrorIs(t, err, tc.err)
			content, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(content))
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Len(t, entries, 1)
		})
	}
}

func TestSizedWriteWorkerReportsMissingSpace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "file")
	unread := iotest.ErrReader(errors.New("the source was read"))
	err := writeSizedFileAs(t.Context(), path, unread, &syscall.SysProcAttr{}, false, 1<<62)
	require.ErrorContains(t, err, "not enough free space")
	_, err = os.Stat(filepath.Dir(path))
	require.ErrorIs(t, err, os.ErrNotExist)
}

// writeOver replaces the content of a small file with size bytes. It calls
// receiving before the first byte and grown as soon as new content starts to
// arrive in the file.
func writeOver(ctx context.Context, t *testing.T, receiving func(path string), grown func()) (path string, size int64, err error) {
	t.Helper()
	size = 256 << 20
	dir := t.TempDir()
	free, err := transferio.AvailableSpace(dir)
	require.NoError(t, err)
	if free < uint64(3*size) {
		t.Skip("not enough free space")
	}
	path = filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
	done := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			select {
			case <-done:
				return
			case <-time.After(100 * time.Microsecond):
			}
			if info, err := os.Stat(path); err == nil && info.Size() > int64(len("original")) {
				grown()
				return
			}
		}
	}()
	first := transferReaderFunc(func([]byte) (int, error) { receiving(path); return 0, io.EOF })
	src := io.MultiReader(first, io.LimitReader(zeros{}, size))
	err = writeSizedFileAs(ctx, path, src, &syscall.SysProcAttr{}, true, size)
	close(done)
	<-watched
	return path, size, err
}

// Cancellation that lands once the old content is being replaced must not stop
// the worker halfway.
func TestCanceledReplacementRunsToItsEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	path, size, err := writeOver(ctx, t, func(string) {}, cancel)
	require.NoError(t, err)
	require.ErrorIs(t, ctx.Err(), context.Canceled, "the copy ended before it could be canceled")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, size, info.Size())
}

func TestKilledReplacementReportsTheDamage(t *testing.T) {
	if _, err := exec.LookPath("pgrep"); err != nil {
		t.Skip("pgrep is not installed")
	}
	var worker atomic.Int64
	_, _, err := writeOver(t.Context(), t, func(path string) {
		// The path is in this test's own directory, so only its worker matches.
		output, err := exec.Command("pgrep", "-f", transferio.WriteWorkerCommand+" "+path).Output()
		require.NoError(t, err)
		pid, err := strconv.ParseInt(strings.TrimSpace(string(output)), 10, 64)
		require.NoError(t, err)
		worker.Store(pid)
	}, func() { _ = syscall.Kill(int(worker.Load()), syscall.SIGKILL) })
	require.ErrorContains(t, err, transferio.DamageWarning)
}

func TestFolderLargerThanTheTempSpaceIsNotArchived(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sparse"), nil, 0644))
	if err := os.Truncate(filepath.Join(dir, "sparse"), 1<<43); err != nil {
		t.Skipf("no sparse files here: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for name, attr := range map[string]*syscall.SysProcAttr{"agent": nil, "worker": {}} {
		_, err := createArchiveAs(ctx, filepath.Join(t.TempDir(), "archive"), []string{dir}, true, attr, 1<<20)
		require.ErrorContains(t, err, "not enough free space for the archive", name)
	}
}

// The reason a transfer of unknown size gives for a timeout is the one it gave
// before sized writes existed.
func TestUnsizedWriteNamesTheDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	stalled := transferReaderFunc(func([]byte) (int, error) { <-ctx.Done(); return 0, ctx.Err() })
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
	err := writeSizedFileAs(ctx, path, io.MultiReader(strings.NewReader("part"), stalled), &syscall.SysProcAttr{}, true, 0)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NotContains(t, err.Error(), context.Canceled.Error())
}
