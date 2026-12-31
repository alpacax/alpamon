package transferio

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestReplaceSpaceOnWindows(t *testing.T) {
	const size, written = 10 << 20, 1 << 20
	file, err := os.Create(filepath.Join(t.TempDir(), "file"))
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	_, err = file.Write(make([]byte, written))
	require.NoError(t, err)
	require.NoError(t, file.Sync())

	// ReFS and Dev Drive volumes share blocks, so nothing counts there.
	var features uint32
	require.NoError(t, windows.GetVolumeInformationByHandle(windows.Handle(file.Fd()), nil, 0, nil, nil, &features, nil, 0))
	want := int64(size - written)
	if features&fileSupportsBlockRefcounting != 0 {
		want = size
	}
	growth, err := replaceGrowth(file, size)
	require.NoError(t, err)
	assert.Equal(t, want, growth)

	require.NoError(t, CheckReplaceSpace(file, size))
	require.ErrorContains(t, CheckReplaceSpace(file, 1<<62), "not enough free space")
	require.NoError(t, CheckStagedReplaceSpace(file, file, size))
	require.ErrorContains(t, CheckStagedReplaceSpace(file, file, 1<<61), "not enough free space")

	var returned uint32
	require.NoError(t, windows.DeviceIoControl(windows.Handle(file.Fd()), windows.FSCTL_SET_SPARSE, nil, 0, nil, 0, &returned, nil))
	growth, err = replaceGrowth(file, size)
	require.NoError(t, err)
	assert.Equal(t, int64(size), growth, "a sparse file may need new blocks")
}
