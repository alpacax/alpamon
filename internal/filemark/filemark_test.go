package filemark

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func markOf(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	mark, err := Read(file)
	require.NoError(t, err)
	return mark
}

func TestAMarkStaysWithItsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	require.NoError(t, os.WriteFile(path, []byte("key"), 0o600))
	other := filepath.Join(filepath.Dir(path), "copy")
	require.NoError(t, os.WriteFile(other, []byte("key"), 0o600))
	mark := markOf(t, path)
	require.NoError(t, os.Chmod(path, 0o640))
	moved := path + "-moved"
	require.NoError(t, os.Rename(path, moved))
	assert.True(t, Same(mark, markOf(t, moved)))
	assert.False(t, Same(mark, markOf(t, other)))
}

func TestSame(t *testing.T) {
	for name, tc := range map[string]struct {
		saved, now string
		same       bool
	}{
		"both with the time":     {"7 5.000000001", "7 5.000000001", true},
		"another time":           {"7 5.000000001", "7 5.000000002", false},
		"another inode":          {"7 5.000000001", "8 5.000000001", false},
		"no time":                {"7", "7", true},
		"no time, another inode": {"7", "77", false},
		"the time came later":    {"7", "7 5.000000001", true},
		"the time is gone":       {"7 5.000000001", "7", false},
		"nothing saved":          {"", "7", false},
		"nothing now":            {"7", "", false},
		"nothing on both":        {"", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.same, Same(tc.saved, tc.now))
		})
	}
}
