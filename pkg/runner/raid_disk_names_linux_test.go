package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The disk list and the partitions must name an array alike, or the partition gets no disk.
func TestRAIDDiskNamesFromDiskstats(t *testing.T) {
	proc := t.TempDir()
	stats := `   8       0 sda 100 0 800 10 100 0 800 10 0 10 20
   8       1 sda1 100 0 800 10 100 0 800 10 0 10 20
   9       0 md0 100 0 800 10 100 0 800 10 0 10 20
 259       0 md0p1 100 0 800 10 100 0 800 10 0 10 20
   9       1 md1 100 0 800 10 100 0 800 10 0 10 20
`
	require.NoError(t, os.WriteFile(filepath.Join(proc, "diskstats"), []byte(stats), 0o600))
	t.Setenv("HOST_PROC", proc)
	original := listPartitions
	t.Cleanup(func() { listPartitions = original })
	listPartitions = func(bool) ([]disk.PartitionStat, error) {
		return []disk.PartitionStat{
			{Device: "/dev/md0p1", Mountpoint: "/data", Fstype: "ext4"},
			{Device: "/dev/md1", Mountpoint: "/logs", Fstype: "xfs"},
		}, nil
	}

	disks, err := getDisks()
	require.NoError(t, err)
	var names []string
	for _, d := range disks {
		names = append(names, d.Name)
	}
	assert.Equal(t, []string{"md0", "md1", "sda"}, names)

	partitions, err := getPartitions()
	require.NoError(t, err)
	require.Len(t, partitions, 2)
	assert.Equal(t, "md0", partitions[0].DiskName)
	assert.Equal(t, "md1", partitions[1].DiskName)
}
