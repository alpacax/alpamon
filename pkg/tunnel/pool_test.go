package tunnel

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// retainingWriter fails every write and keeps the slice, as an smux stream on a closed session can.
type retainingWriter struct{ kept []byte }

func (w *retainingWriter) Write(p []byte) (int, error) {
	w.kept = p
	return 0, io.ErrClosedPipe
}

func TestCopyRetained_GivenFailedWrite_WhenLaterCopiesRun_ThenItsBytesStay(t *testing.T) {
	for range 100 { // the pool may hand out any buffer it holds
		dst := &retainingWriter{}
		_, err := CopyRetained(dst, strings.NewReader("first"))
		require.ErrorIs(t, err, io.ErrClosedPipe)

		_, err = CopyRetained(io.Discard, strings.NewReader("other"))
		require.NoError(t, err)

		require.Equal(t, "first", string(dst.kept), "a later copy reused the buffer")
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestCopyRetained(t *testing.T) {
	large := strings.Repeat("x", copyBufferSize*2+1)
	broken := errors.New("broken source")
	tests := map[string]struct {
		dst     io.Writer
		src     io.Reader
		written int64
		err     error
	}{
		"empty source":              {&bytes.Buffer{}, strings.NewReader(""), 0, nil},
		"more than one buffer":      {&bytes.Buffer{}, strings.NewReader(large), int64(len(large)), nil},
		"data together with EOF":    {&bytes.Buffer{}, iotest.DataErrReader(strings.NewReader("abc")), 3, nil},
		"source that fails":         {&bytes.Buffer{}, io.MultiReader(strings.NewReader("ab"), iotest.ErrReader(broken)), 2, broken},
		"destination that is short": {shortWriter{}, strings.NewReader("abc"), 2, io.ErrShortWrite},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			written, err := CopyRetained(tt.dst, tt.src)

			assert.ErrorIs(t, err, tt.err)
			assert.Equal(t, tt.written, written)
		})
	}
}

type shortcutSource struct{ io.Reader }

func (shortcutSource) WriteTo(io.Writer) (int64, error) { return 0, errors.New("WriteTo was used") }

type shortcutSink struct{ bytes.Buffer }

func (*shortcutSink) ReadFrom(io.Reader) (int64, error) { return 0, errors.New("ReadFrom was used") }

func TestCopyRetained_GivenEndsWithTheirOwnCopy_WhenCopying_ThenItUsesItsOwnBuffer(t *testing.T) {
	dst := &shortcutSink{}

	_, err := CopyRetained(dst, shortcutSource{strings.NewReader("abc")})

	require.NoError(t, err)
	assert.Equal(t, "abc", dst.String())
}
