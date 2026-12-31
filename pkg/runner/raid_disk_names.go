package runner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/google/go-cmp/cmp"
	"github.com/rs/zerolog/log"
)

// legacyRAIDName is the one name earlier versions gave to every numbered software RAID array.
const legacyRAIDName = "md"

var (
	raidDiskPattern     = regexp.MustCompile(`^md(_d)?\d+$`)
	numberedRAIDPattern = regexp.MustCompile(`^md(\d+)$`)
)

// raidSyncTimeout bounds one ordered sync, because every other sync waits for it. The
// next one continues from the rows stored by then.
var raidSyncTimeout = 30 * time.Second

// raidSyncPending is set while an ordered sync has not finished. The stored disks alone
// may then look complete although a partition still has to move. Guarded by syncMutex.
var raidSyncPending bool

// syncRAIDDisks syncs disks and partitions itself when the stored arrays differ from the
// current ones or still have a name from an earlier version, and returns the categories
// left to sync. When a step fails, both wait for the next sync, which starts over from
// the rows stored then.
func syncRAIDDisks(session *scheduler.Session, snap syncSnapshot, required []string) []string {
	isDiskKey := func(key string) bool { return key == "disks" || key == "partitions" }
	_, disksRead := snap.data["disks"]
	_, partitionsRead := snap.data["partitions"]
	retry := raidSyncPending && (disksRead || partitionsRead)
	if !retry && !slices.ContainsFunc(required, isDiskKey) {
		return required
	}

	left, err := syncRAIDRows(session, snap, required)
	raidSyncPending = err != nil
	if err != nil {
		log.Warn().Err(err).Msg("Failed to sync software RAID disks, leaving disks and partitions for the next sync.")
		return without(required, "disks", "partitions")
	}
	return left
}

func without(keys []string, drop ...string) []string {
	return slices.DeleteFunc(slices.Clone(keys), func(key string) bool { return slices.Contains(drop, key) })
}

// syncRAIDRows sends one request at a time, because queued requests may be delivered in
// any order. A partition can only be linked to a disk that is already stored, and
// deleting a disk deletes the partitions still linked to it. So new names come first,
// then the partitions, then the deletion of old names. It returns the categories left for
// the ordinary sync.
func syncRAIDRows(session *scheduler.Session, snap syncSnapshot, required []string) (left []string, err error) {
	// Decide by the list that the ordinary sync would delete by.
	disks, ok := snap.data["disks"].([]Disk)
	if !ok {
		disks, err = collectDisks()
	}
	hasRAID := raidSyncPending || hasRAIDPartition(snap) ||
		slices.ContainsFunc(disks, func(d Disk) bool { return raidDiskPattern.MatchString(d.Name) })
	// Without an array, only deleting a stored disk can go wrong, and partitions do not wait.
	if !hasRAID && (err != nil || !slices.Contains(required, "disks")) {
		return required, nil
	}
	if err != nil {
		return nil, err
	}
	diskDef, partitionDef := commitDefs["disks"], commitDefs["partitions"]
	deadline := time.Now().Add(raidSyncTimeout)
	storedDisks, err := fetchRows[Disk](session, diskDef, deadline)
	if err != nil && !hasRAID {
		log.Warn().Err(err).Msg("Failed to read the stored disks, leaving them for the next sync.")
		return without(required, "disks"), nil
	}
	if err != nil {
		return nil, err
	}
	if !raidSyncPending && !needsOrderedSync(disks, storedDisks) {
		return required, nil
	}
	partitions, err := getPartitions()
	if err != nil {
		return nil, err
	}
	// Read again after the partitions, so that the disk of a partition mounted meanwhile is included.
	if disks, err = collectDisks(); err != nil {
		return nil, err
	}

	diskWrites, diskDeletes := diffRows(diskDef, disks, storedDisks, renamedRAIDDisk(disks, storedDisks))
	diskHash := computeFingerprint(disks)
	if err := sendRows(session, deadline, diskWrites, diskHash, len(diskDeletes) == 0); err != nil {
		return nil, err
	}

	storedPartitions, err := fetchRows[Partition](session, partitionDef, deadline)
	if err != nil {
		return nil, err
	}
	complete := true
	if !slices.Contains(required, "partitions") {
		// The server did not ask for partitions, so none is deleted. The hash is left out
		// then, and a later sync compares the partitions again.
		absent := absentPartitions(partitions, storedPartitions, disks)
		complete = len(absent) == 0
		partitions = append(partitions, absent...)
	}
	writes, deletes := diffRows(partitionDef, partitions, storedPartitions, nil)
	writes = append(writes, deletes...)
	if complete && len(writes) == 0 && len(storedPartitions) > 0 {
		// Renaming the disk was enough, but the server records a hash only with a write.
		row := storedPartitions[0]
		writes = []rowWrite{{http.MethodPatch, partitionDef.URL + row.GetID() + "/", row.GetData()}}
	}
	if err := sendRows(session, deadline, writes, computeFingerprint(partitions), complete); err != nil {
		return nil, err
	}

	if !slices.Contains(required, "disks") {
		diskDeletes = nil // left to a disk sync, which follows because no hash was sent
	}
	return without(required, "disks", "partitions"), sendRows(session, deadline, diskDeletes, diskHash, true)
}

// absentPartitions returns the stored partitions that are not mounted now. One on an
// array names its current disk, because the disk it is linked to may be deleted next.
func absentPartitions(mounted, stored []Partition, disks []Disk) []Partition {
	var absent []Partition
	for _, row := range stored {
		if slices.ContainsFunc(mounted, func(p Partition) bool { return p.Name == row.Name }) {
			continue
		}
		if name := utils.ParseDiskName(row.Name); raidDiskPattern.MatchString(name) && hasDisk(disks, name) {
			row.DiskName = name
		}
		absent = append(absent, row)
	}
	return absent
}

// hasRAIDPartition reports whether a collected partition is on an array, whose new name
// may not be stored yet.
func hasRAIDPartition(snap syncSnapshot) bool {
	partitions, _ := snap.data["partitions"].([]Partition)
	return slices.ContainsFunc(partitions, func(p Partition) bool { return raidDiskPattern.MatchString(p.DiskName) })
}

func collectDisks() ([]Disk, error) {
	collected, err := syncerMap["disks"].Collect()
	if err != nil {
		return nil, err
	}
	disks, ok := collected.([]Disk)
	if !ok {
		return nil, fmt.Errorf("unexpected data type %T for disks", collected)
	}
	return disks, nil
}

// needsOrderedSync reports whether the ordinary sync would add an array or delete one.
func needsOrderedSync(disks, storedDisks []Disk) bool {
	if slices.ContainsFunc(storedDisks, func(d Disk) bool {
		return isLegacyRAIDDisk(d.Name) || raidDiskPattern.MatchString(d.Name) && !hasDisk(disks, d.Name)
	}) {
		return true
	}
	return slices.ContainsFunc(disks, func(d Disk) bool {
		return raidDiskPattern.MatchString(d.Name) && !hasDisk(storedDisks, d.Name)
	})
}

func hasDisk(disks []Disk, name string) bool {
	return slices.ContainsFunc(disks, func(d Disk) bool { return d.Name == name })
}

// isLegacyRAIDDisk reports whether a stored disk is the shared "md" row or the row of an
// array's partition, such as md0p1.
func isLegacyRAIDDisk(name string) bool {
	base := utils.GetDiskBaseName(name)
	return name == legacyRAIDName || base != name && raidDiskPattern.MatchString(base)
}

// renamedRAIDDisk maps the ID of the stored "md" row to the array that takes it over, the
// one with the lowest number. An md_d array never had the name "md". The result is empty
// when that array already has a row of its own.
func renamedRAIDDisk(disks, storedDisks []Disk) map[string]string {
	first, lowest := "", 0
	for _, d := range disks {
		m := numberedRAIDPattern.FindStringSubmatch(d.Name)
		if m == nil {
			continue
		}
		number, err := strconv.Atoi(m[1])
		if err == nil && (first == "" || number < lowest) {
			first, lowest = d.Name, number
		}
	}
	i := slices.IndexFunc(storedDisks, func(d Disk) bool { return d.Name == legacyRAIDName })
	if first == "" || i < 0 || hasDisk(storedDisks, first) {
		return nil
	}
	return map[string]string{storedDisks[i].ID: first}
}

type rowWrite struct {
	method, url string
	data        any
}

// diffRows returns the requests that store current, and apart from them those that delete
// the other rows. renamed maps a stored row's ID to the key it changes to.
func diffRows[T ComparableData](def commitDef, current, stored []T, renamed map[string]string) (writes, deletes []rowWrite) {
	known := make(map[any]T, len(current))
	for _, row := range current {
		known[row.GetKey()] = row
	}
	found := make(map[any]bool, len(stored))
	for _, row := range stored {
		key := row.GetKey()
		if name, ok := renamed[row.GetID()]; ok {
			key = name
		}
		url := def.URL + row.GetID() + "/"
		match, ok := known[key]
		if !ok {
			deletes = append(deletes, rowWrite{http.MethodDelete, url, nil})
			continue
		}
		found[key] = true
		if !cmp.Equal(match.GetComparableData(), row.GetComparableData()) {
			writes = append(writes, rowWrite{http.MethodPatch, url, match.GetData()})
		}
	}

	var added []any
	for _, row := range current {
		if !found[row.GetKey()] {
			added = append(added, row.GetData())
		}
	}
	if len(added) > 0 {
		writes = append(writes, rowWrite{http.MethodPost, def.URL, added})
	}
	return writes, deletes
}

// sendRows sends the writes in order and stops at the first failure. The hash tells the
// server that the category is complete, so only its last write carries it.
func sendRows(session *scheduler.Session, deadline time.Time, writes []rowWrite, hash string, completes bool) error {
	for i, w := range writes {
		var headers scheduler.Headers
		if completes && i == len(writes)-1 {
			headers = syncHashHeader(hash)
		}
		timeout, err := timeoutBefore(deadline)
		if err != nil {
			return err
		}
		_, status, _, err := session.RequestWithHeaders(w.method, w.url, w.data, timeout, headers)
		if err != nil {
			return err
		}
		if !utils.IsSuccessStatusCode(status) {
			return fmt.Errorf("%s %s returned HTTP %d", w.method, w.url, status)
		}
	}
	return nil
}

// timeoutBefore returns the timeout of a request that must end by the deadline.
func timeoutBefore(deadline time.Time) (time.Duration, error) {
	left := time.Until(deadline)
	if left <= 0 {
		return 0, fmt.Errorf("not finished within %s", raidSyncTimeout)
	}
	return min(left, scheduler.DefaultRequestTimeout), nil
}

func fetchRows[T any](session *scheduler.Session, def commitDef, deadline time.Time) ([]T, error) {
	timeout, err := timeoutBefore(deadline)
	if err != nil {
		return nil, err
	}
	url := utils.JoinPath(def.URL, def.URLSuffix)
	resp, status, err := session.Get(url, timeout)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned HTTP %d", url, status)
	}
	var rows []T
	if err := json.Unmarshal(resp, &rows); err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	return rows, nil
}
