package diskio

import (
	"context"
	"errors"
	"math/rand"
	"os"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/testutil/dbtest"
	"github.com/alpacax/alpamon/v2/pkg/collector/check/base"
	"github.com/alpacax/alpamon/v2/pkg/db/ent"
	"github.com/google/uuid"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

var dbFileName = "io.db"

type DiskIOCheckSuite struct {
	suite.Suite
	client       *ent.Client
	collectCheck *CollectCheck
	sendCheck    *SendCheck
	ctx          context.Context
}

func (suite *DiskIOCheckSuite) SetupSuite() {
	suite.client = dbtest.Open(suite.T(), dbFileName)
	buffer := base.NewCheckBuffer(10)
	collect_args := &base.CheckArgs{
		Type:     base.DiskIOCollector,
		Name:     string(base.DiskIOCollector) + "_" + uuid.NewString(),
		Interval: time.Duration(1 * time.Second),
		Buffer:   buffer,
		Client:   suite.client,
	}
	send_args := &base.CheckArgs{
		Type:     base.DiskIO,
		Name:     string(base.DiskIO) + "_" + uuid.NewString(),
		Interval: time.Duration(1 * time.Second),
		Buffer:   buffer,
		Client:   suite.client,
	}
	suite.collectCheck = NewCheck(collect_args).(*CollectCheck)
	suite.sendCheck = NewCheck(send_args).(*SendCheck)
	suite.ctx = context.Background()
}

func (suite *DiskIOCheckSuite) TearDownSuite() {
	// Close the ent client first. On Windows, os.Remove fails with
	// a sharing violation if the underlying SQLite file handle is still
	// open. On Unix, the unlink succeeds either way, so this is a no-op
	// for Linux/macOS runners.
	if suite.client != nil {
		_ = suite.client.Close()
	}
	err := os.Remove(dbFileName)
	suite.Require().NoError(err, "failed to delete test db file")
}

func (suite *DiskIOCheckSuite) TestCollectDiskIO() {
	ioCounters, err := suite.collectCheck.collectDiskIO()
	assert.NoError(suite.T(), err, "Failed to get disk io.")

	assert.NotEmpty(suite.T(), ioCounters, "Disk IO should not be empty")
	for name, ioCounter := range ioCounters {
		assert.NotEmpty(suite.T(), name, "Device name should not be empty")
		assert.GreaterOrEqual(suite.T(), ioCounter.ReadBytes, uint64(0), "Read bytes should be non-negative.")
		assert.GreaterOrEqual(suite.T(), ioCounter.WriteBytes, uint64(0), "Write bytes should be non-negative.")
	}
}

func (suite *DiskIOCheckSuite) TestSaveDiskIO() {
	ioCounters, err := suite.collectCheck.collectDiskIO()
	assert.NoError(suite.T(), err, "Failed to get disk io.")

	data := suite.collectCheck.parseDiskIO(ioCounters)

	err = suite.collectCheck.saveDiskIO(data, suite.ctx)
	assert.NoError(suite.T(), err, "Failed to save cpu usage.")
}

func (suite *DiskIOCheckSuite) TestGetDiskIO() {
	err := suite.collectCheck.GetClient().DiskIO.Create().
		SetTimestamp(time.Now()).
		SetDevice(uuid.NewString()).
		SetReadBps(rand.Float64()).
		SetWriteBps(rand.Float64()).Exec(suite.ctx)
	assert.NoError(suite.T(), err, "Failed to create disk io.")

	staleDevice := "stale-" + uuid.NewString()
	err = suite.collectCheck.GetClient().DiskIO.Create().
		SetTimestamp(time.Now().Add(-2 * time.Second)).
		SetDevice(staleDevice).
		SetReadBps(rand.Float64()).
		SetWriteBps(rand.Float64()).Exec(suite.ctx)
	assert.NoError(suite.T(), err, "Failed to create stale disk io.")

	querySet, err := suite.sendCheck.getDiskIO(suite.ctx)
	assert.NoError(suite.T(), err, "Failed to get disk io queryset.")
	assert.NotEmpty(suite.T(), querySet, "Disk IO queryset should not be empty")

	for _, row := range querySet {
		assert.NotEqual(suite.T(), staleDevice, row.Device, "Disk IO queryset should exclude rows outside the interval window")
	}
}

func TestDiskIOCheckSuite(t *testing.T) {
	suite.Run(t, new(DiskIOCheckSuite))
}

func newDiskIOCollector() *CollectCheck {
	return NewCheck(&base.CheckArgs{
		Type:     base.DiskIOCollector,
		Interval: time.Second,
	}).(*CollectCheck)
}

func TestParseDiskIOReportsEachDiskOnce(t *testing.T) {
	// Bytes read per second by each counter, and the rate expected per device.
	tests := []struct {
		name  string
		rates map[string]uint64
		want  map[string]float64
	}{
		{
			name:  "scsi disk with partitions",
			rates: map[string]uint64{"sda": 1000, "sda1": 600, "sda2": 300},
			want:  map[string]float64{"sda": 1000},
		},
		{
			name:  "nvme disk with partitions",
			rates: map[string]uint64{"nvme0n1": 1000, "nvme0n1p1": 600, "nvme0n1p2": 300},
			want:  map[string]float64{"nvme0n1": 1000},
		},
		{
			name:  "partitions without their disk",
			rates: map[string]uint64{"xvda1": 700, "xvda2": 300},
			want:  map[string]float64{"xvda": 1000},
		},
		{
			name:  "software raid arrays",
			rates: map[string]uint64{"md0": 1000, "md0p1": 600, "md1": 300},
			want:  map[string]float64{"md0": 1000, "md1": 300},
		},
		{
			name:  "several disks and a virtual one",
			rates: map[string]uint64{"sda": 1000, "sda1": 1000, "sdb": 50, "dm-0": 20, "loop0": 5},
			want:  map[string]float64{"sda": 1000, "sdb": 50, "dm-0": 20},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			check := newDiskIOCollector()
			// Map iteration order is random, so repeat to cover every order.
			for tick := uint64(1); tick <= 50; tick++ {
				counters := make(map[string]disk.IOCountersStat)
				for name, rate := range tt.rates {
					counters[name] = disk.IOCountersStat{ReadBytes: rate * tick, WriteBytes: 2 * rate * tick}
				}

				data := check.parseDiskIO(counters)
				require.Len(t, data, len(tt.want), "tick %d", tick)
				for _, result := range data {
					want, ok := tt.want[result.Device]
					require.True(t, ok, "unexpected device %q", result.Device)
					if tick == 1 {
						want = 0 // nothing to compare the first sample with
					}
					require.Equal(t, want, *result.ReadBps, "tick %d, %s read", tick, result.Device)
					require.Equal(t, 2*want, *result.WriteBps, "tick %d, %s write", tick, result.Device)
				}
			}
		})
	}
}

// Bytes counted while a device was missing do not belong to one interval.
func TestParseDiskIODropsTheSampleOfAMissingDevice(t *testing.T) {
	check := newDiskIOCollector()
	check.parseDiskIO(map[string]disk.IOCountersStat{"sda": {ReadBytes: 1000}})
	check.parseDiskIO(map[string]disk.IOCountersStat{"sdb": {ReadBytes: 1000}})

	data := check.parseDiskIO(map[string]disk.IOCountersStat{"sda": {ReadBytes: 34000}})
	require.Len(t, data, 1)
	assert.Zero(t, *data[0].ReadBps)
}

// A failed collection leaves a gap, so the next sample has nothing to compare with.
func TestCollectDiskIODropsTheLastSampleOnFailure(t *testing.T) {
	check := newDiskIOCollector()
	check.parseDiskIO(map[string]disk.IOCountersStat{"sda": {ReadBytes: 1000}})

	readErr := errors.New("read failed")
	check.readCounters = func(...string) (map[string]disk.IOCountersStat, error) {
		return nil, readErr
	}
	require.ErrorIs(t, check.Execute(t.Context()), readErr)

	data := check.parseDiskIO(map[string]disk.IOCountersStat{"sda": {ReadBytes: 3000}})
	require.Len(t, data, 1)
	assert.Zero(t, *data[0].ReadBps)
}
