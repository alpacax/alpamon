//go:build !windows

package file

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
			return io.MultiReader(strings.NewReader(replacement), readerFunc(func([]byte) (int, error) { cancel(); return 0, io.EOF }))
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

// Cancellation that lands once the old content is being replaced must not stop
// the worker halfway.
func TestCanceledReplacementRunsToItsEnd(t *testing.T) {
	const size = 256 << 20
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if info, err := os.Stat(path); err == nil && info.Size() > int64(len("original")) {
				cancel()
			}
			time.Sleep(100 * time.Microsecond)
		}
	}()
	require.NoError(t, writeSizedFileAs(ctx, path, io.LimitReader(zeros{}, size), &syscall.SysProcAttr{}, true, size))
	require.ErrorIs(t, ctx.Err(), context.Canceled, "the copy ended before it could be canceled")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, int64(size), info.Size())
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
