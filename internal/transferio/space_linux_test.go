package transferio

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// setKind exists because the type of Statfs_t.Type depends on the architecture.
func setKind[T ~int32 | ~int64 | ~uint32](kind *T, magic int64) { *kind = T(magic) }

func TestReplaceGrowthPerFilesystem(t *testing.T) {
	const size = 10 << 20
	file, allocated := fileWithBlocks(t)
	if allocated < 1<<20 {
		t.Skip("this filesystem does not store the file in full")
	}
	for _, tc := range []struct {
		name string
		kind int64
		want int64
	}{
		{"ext4", unix.EXT4_SUPER_MAGIC, size - allocated},
		{"tmpfs", unix.TMPFS_MAGIC, size - allocated},
		{"btrfs", unix.BTRFS_SUPER_MAGIC, size},
		{"overlay", unix.OVERLAYFS_SUPER_MAGIC, size},
		{"unknown", 1, size},
	} {
		var volume unix.Statfs_t
		setKind(&volume.Type, tc.kind)
		got, err := replaceGrowth(file, volume, size)
		require.NoError(t, err)
		assert.Equal(t, tc.want, got, tc.name)
	}

	// Writing into a hole takes a new block on any filesystem.
	require.NoError(t, file.Truncate(2<<20))
	var volume unix.Statfs_t
	setKind(&volume.Type, unix.EXT4_SUPER_MAGIC)
	got, err := replaceGrowth(file, volume, size)
	require.NoError(t, err)
	assert.Equal(t, int64(size), got)
}

func TestWritableSpaceReadsTheVolume(t *testing.T) {
	assert.Equal(t, uint64(8*512), statfsWritable(unix.Statfs_t{Blocks: 9, Bavail: 8, Bsize: 1 << 20, Frsize: 512}))
	assert.Equal(t, uint64(8*4096), statfsWritable(unix.Statfs_t{Blocks: 9, Bavail: 8, Bsize: 4096}))
	assert.Zero(t, statfsWritable(unix.Statfs_t{Blocks: 9, Bsize: 4096}))
	assert.Equal(t, uint64(math.MaxUint64), statfsWritable(unix.Statfs_t{Bsize: 4096}), "no limit")
}

func TestReservationTakesTheSpace(t *testing.T) {
	const size = 4 << 20
	for name, sparse := range map[string]int64{"short file": 0, "sparse file of the same size": size, "longer sparse file": 2 * size} {
		file, err := os.Create(filepath.Join(t.TempDir(), "file"))
		require.NoError(t, err)
		_, err = file.WriteString(oldContent)
		require.NoError(t, err)
		if sparse > 0 {
			require.NoError(t, file.Truncate(sparse))
		}
		if err := preallocate(file, 0, 1); errors.Is(err, unix.EOPNOTSUPP) {
			t.Skip("this filesystem cannot reserve space")
		}
		before, err := file.Stat()
		require.NoError(t, err)
		require.NoError(t, reserveGrowth(file, size))
		after, err := file.Stat()
		require.NoError(t, err)
		assert.Equal(t, before.Size(), after.Size(), name)
		assert.GreaterOrEqual(t, after.Sys().(*syscall.Stat_t).Blocks*512, int64(size), name)
		head := make([]byte, len(oldContent))
		_, err = file.ReadAt(head, 0)
		require.NoError(t, err)
		assert.Equal(t, oldContent, string(head), name)

		require.NoError(t, releaseReserved(file))
		if sparse == 0 {
			released, err := file.Stat()
			require.NoError(t, err)
			assert.Less(t, released.Sys().(*syscall.Stat_t).Blocks*512, int64(1<<20), name)
		}
		require.NoError(t, file.Close())
	}
}

func TestFailedReservationKeepsTheFile(t *testing.T) {
	var volume unix.Statfs_t
	if err := unix.Statfs("/dev/shm", &volume); err != nil || uint32(volume.Type) != unix.TMPFS_MAGIC || volume.Blocks == 0 {
		t.Skip("/dev/shm is not a tmpfs with a limit")
	}
	file, err := os.CreateTemp("/dev/shm", "alpamon-reserve-")
	require.NoError(t, err)
	defer func() { _ = os.Remove(file.Name()) }()
	defer func() { _ = file.Close() }()
	_, err = file.WriteString(oldContent)
	require.NoError(t, err)
	require.ErrorIs(t, reserveGrowth(file, 2*int64(volume.Blocks)*int64(volume.Bsize)), unix.ENOSPC)
	content, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	assert.Equal(t, oldContent, string(content))
}

func TestSharedBlocksAreFound(t *testing.T) {
	file, _ := fileWithBlocks(t)
	if sharesBlocks(file) {
		t.Skip("this filesystem does not say which blocks are shared")
	}
	clone, err := os.Create(file.Name() + "-clone")
	require.NoError(t, err)
	defer func() { _ = clone.Close() }()
	if err := unix.IoctlFileClone(int(clone.Fd()), int(file.Fd())); err != nil {
		t.Skipf("no shared blocks on this filesystem: %v", err)
	}
	assert.True(t, sharesBlocks(file))
}
