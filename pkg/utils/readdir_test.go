package utils

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A cancel checked only between batches would let a closed session walk a whole batch more.
func TestEachName_StopsMidBatchOnCancel(t *testing.T) {
	dir := t.TempDir()
	for i := range readdirBatch + 1 {
		require.NoError(t, os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), nil, 0o600))
	}
	f, err := os.Open(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	seen := 0

	err = EachName(ctx, f, func(string) error {
		seen++
		cancel()
		return nil
	})

	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, seen)
}
