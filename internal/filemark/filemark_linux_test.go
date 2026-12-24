package filemark

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestAMarkWithoutStatx(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	require.NoError(t, os.WriteFile(path, []byte("key"), 0o600))
	other := filepath.Join(filepath.Dir(path), "copy")
	require.NoError(t, os.WriteFile(other, []byte("key"), 0o600))
	full := markOf(t, path)
	previous := statx
	t.Cleanup(func() { statx = previous })
	for _, failure := range []error{unix.ENOSYS, unix.EPERM} {
		t.Run(failure.Error(), func(t *testing.T) {
			statx = func(int, string, int, int, *unix.Statx_t) error { return failure }
			mark := markOf(t, path)
			assert.NotContains(t, mark, " ", "it has no time")
			assert.True(t, Same(mark, markOf(t, path)))
			assert.True(t, Same(mark, full), "the same host after an update")
			assert.False(t, Same(mark, markOf(t, other)))
		})
	}
}
