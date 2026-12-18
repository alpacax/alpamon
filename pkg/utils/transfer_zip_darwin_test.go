package utils

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransferZipVolumeCase(t *testing.T) {
	src, dest := newZipFixture(t, []zipEntry{{name: "Item", body: "one"}, {name: "item", body: "two"}})
	_, err := os.Stat(filepath.Join(filepath.Dir(src), "ESC.ZIP"))
	var status bytes.Buffer
	code := RunExtractWorker(t.Context(), src, dest, &status, nil)
	entries, readErr := os.ReadDir(dest)
	require.NoError(t, readErr)
	if os.IsNotExist(err) {
		require.Zero(t, code, status.String())
		assert.Len(t, entries, 2)
		return
	}
	require.NoError(t, err)
	assert.Equal(t, 1, code)
	assert.Contains(t, status.String(), "duplicate")
	assert.Empty(t, entries)
}

func TestTransferZipVolumeNames(t *testing.T) {
	for _, other := range []string{"Re\u0301sume\u0301", "RE\u0301SUME\u0301"} {
		src, dest := newZipFixture(t, []zipEntry{{name: "Résumé", body: "one"}, {name: other, body: "two"}})
		// Check how the same volume treats the two spellings outside dest.
		parent := filepath.Dir(src)
		require.NoError(t, os.WriteFile(filepath.Join(parent, "Résumé"), nil, 0600))
		_, lookup := os.Stat(filepath.Join(parent, other))
		var status bytes.Buffer
		code := RunExtractWorker(t.Context(), src, dest, &status, nil)
		entries, err := os.ReadDir(dest)
		require.NoError(t, err)
		if os.IsNotExist(lookup) {
			require.Zero(t, code, status.String())
			assert.Len(t, entries, 2)
			continue
		}
		require.NoError(t, lookup)
		assert.Equal(t, 1, code)
		assert.Contains(t, status.String(), "duplicate")
		assert.Empty(t, entries)
	}
}
