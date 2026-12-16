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
