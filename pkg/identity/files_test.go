package identity

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDiskFullDoesNotPublishPartialIdentityFile(t *testing.T) {
	files, err := openProtectedFiles(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, files.Close()) })

	err = writeProtectedFile(files, "identity.material", func(file *os.File) error {
		_, err := file.Write([]byte("partial"))
		if err != nil {
			return err
		}
		return syscall.ENOSPC
	})
	require.ErrorIs(t, err, syscall.ENOSPC)
	for _, name := range []string{"identity.material", "identity.material.tmp"} {
		_, err := files.Lstat(name)
		assert.ErrorIs(t, err, os.ErrNotExist)
	}
	require.NoError(t, writeProtected(files, "identity.material", []byte("complete")))
	data, err := readProtected(files, "identity.material", 8)
	require.NoError(t, err)
	assert.Equal(t, "complete", string(data))
}

func TestCorruptStoreFailsClosed(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	path := filepath.Join(root, "alpamon.db")
	store, err := OpenAt(ctx, path)
	require.NoError(t, err)
	key, err := store.InstallationKey(ctx)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	materialPath := filepath.Join(root, "identity", key.recordID+".material")
	require.NoError(t, os.WriteFile(materialPath, []byte("corrupt"), 0o600))
	_, err = OpenAt(ctx, path)
	assert.ErrorIs(t, err, errCorruptStore)
	got, err := os.ReadFile(materialPath)
	require.NoError(t, err)
	assert.Equal(t, "corrupt", string(got))
}
