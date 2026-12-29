package diskio

import (
	"context"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/collector/check/base"
	"github.com/alpacax/alpamon/v2/pkg/db/ent"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/shirou/gopsutil/v4/disk"
)

type CollectCheck struct {
	base.BaseCheck
	lastMetric   map[string]disk.IOCountersStat
	readCounters func(names ...string) (map[string]disk.IOCountersStat, error)
}

func (c *CollectCheck) Execute(ctx context.Context) error {
	err := c.collectAndSaveDiskIO(ctx)
	if err != nil {
		return err
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	return nil
}

func (c *CollectCheck) collectAndSaveDiskIO(ctx context.Context) error {
	ioCounters, err := c.collectDiskIO()
	if err != nil {
		c.lastMetric = nil // the next sample would span the missed interval
		return err
	}

	data := c.parseDiskIO(ioCounters)
	if len(data) == 0 {
		return nil
	}

	err = c.saveDiskIO(data, ctx)
	if err != nil {
		return err
	}

	return nil
}

// parseDiskIO returns one result per disk, named as the disk list names it.
// A disk's own counter already includes its partitions, so they are added up
// only when the host reports no counter for the disk itself.
func (c *CollectCheck) parseDiskIO(ioCounters map[string]disk.IOCountersStat) []base.CheckResult {
	var data []base.CheckResult
	indexes := make(map[string]int)
	for name, ioCounter := range ioCounters {
		if utils.IsVirtualDisk(name) {
			continue
		}

		baseName := utils.GetDiskBaseName(name)
		if _, hasDisk := ioCounters[baseName]; hasDisk && baseName != name {
			continue
		}

		var readBps, writeBps float64
		if lastCounter, exist := c.lastMetric[name]; exist {
			readBps, writeBps = utils.CalculateDiskIOBps(ioCounter, lastCounter, c.GetInterval())
		}

		if i, exist := indexes[baseName]; exist {
			*data[i].ReadBps += readBps
			*data[i].WriteBps += writeBps
			continue
		}
		indexes[baseName] = len(data)
		data = append(data, base.CheckResult{
			Timestamp: time.Now(),
			Device:    baseName,
			ReadBps:   &readBps,
			WriteBps:  &writeBps,
		})
	}

	// Keep only this sample: a rate must never span more than one interval.
	c.lastMetric = ioCounters

	return data
}

func (c *CollectCheck) collectDiskIO() (map[string]disk.IOCountersStat, error) {
	ioCounters, err := c.readCounters()
	if err != nil {
		return nil, err
	}

	return ioCounters, nil
}

func (c *CollectCheck) saveDiskIO(data []base.CheckResult, ctx context.Context) error {
	client := c.GetClient()
	err := client.DiskIO.MapCreateBulk(data, func(q *ent.DiskIOCreate, i int) {
		q.SetTimestamp(data[i].Timestamp).
			SetDevice(data[i].Device).
			SetReadBps(*data[i].ReadBps).
			SetWriteBps(*data[i].WriteBps)
	}).Exec(ctx)
	if err != nil {
		return err
	}

	return nil
}
