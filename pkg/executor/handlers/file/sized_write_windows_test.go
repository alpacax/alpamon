package file

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSizedWriteOnWindows(t *testing.T) {
	const original, replacement = "the original content", "new"
	broken := errors.New("digest mismatch")
	for _, tc := range []struct {
		name              string
		exists, overwrite bool
		src               io.Reader
		size              int64
		want              string
		err               error
	}{
		{name: "new file", src: strings.NewReader(replacement), size: 3, want: replacement},
		{name: "existing file", exists: true, overwrite: true, src: strings.NewReader(replacement), size: 3, want: replacement},
		{name: "overwrite not allowed", exists: true, src: strings.NewReader(replacement), size: 3, want: original, err: os.ErrExist},
		{name: "source fails", exists: true, overwrite: true, src: io.MultiReader(strings.NewReader("part"), iotest.ErrReader(broken)), size: 100, want: original, err: broken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "file")
			if tc.exists {
				require.NoError(t, os.WriteFile(path, []byte(original), 0600))
			}
			require.ErrorIs(t, writeSizedFileAs(t.Context(), path, tc.src, nil, tc.overwrite, tc.size), tc.err)
			content, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(content))
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Len(t, entries, 1, "a temporary file was left behind")
		})
	}

	path := filepath.Join(t.TempDir(), "file")
	require.ErrorContains(t, writeSizedFileAs(t.Context(), path, iotest.ErrReader(broken), nil, false, 1<<62), "not enough free space")

	// A file that appears while the content arrives is not overwritten.
	late := iotest.ErrReader(io.EOF)
	require.ErrorIs(t, writeSizedFileAs(t.Context(), path, io.MultiReader(strings.NewReader(replacement), writeOnRead{path, late}), nil, false, 3), os.ErrExist)
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, original, string(content))
}

type writeOnRead struct {
	path string
	io.Reader
}

func (w writeOnRead) Read(p []byte) (int, error) {
	if err := os.WriteFile(w.path, []byte("the original content"), 0600); err != nil {
		return 0, err
	}
	return w.Reader.Read(p)
}
