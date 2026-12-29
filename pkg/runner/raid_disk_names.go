package runner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"

	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

// legacyRAIDName is the one name earlier versions gave to every numbered software RAID array.
const legacyRAIDName = "md"

var (
	raidDiskPattern     = regexp.MustCompile(`^md(_d)?\d+$`)
	numberedRAIDPattern = regexp.MustCompile(`^md(\d+)$`)
)

func isDiskSyncKey(key string) bool { return key == "disks" || key == "partitions" }

// moveLegacyRAIDDisks moves stored rows off the disk names earlier versions gave to
// software RAID, and returns the categories to sync now. When a step fails, disks and
// partitions wait for the next sync, which starts over from the rows stored then.
func moveLegacyRAIDDisks(session *scheduler.Session, snap syncSnapshot, required []string) []string {
	if !slices.ContainsFunc(required, isDiskSyncKey) {
		return required
	}
	disks, err := snapshotRows[Disk](snap, "disks")
	if err != nil {
		return required
	}
	partitions, err := snapshotRows[Partition](snap, "partitions")
	if err != nil {
		return required
	}
	if err := renameLegacyRAIDDisks(session, disks, partitions); err != nil {
		log.Warn().Err(err).Msg("Failed to update software RAID disk names, leaving disks and partitions for the next sync.")
		return slices.DeleteFunc(slices.Clone(required), isDiskSyncKey)
	}
	return required
}

// renameLegacyRAIDDisks prepares the stored rows for the ordinary sync, which deletes a
// disk whose name is gone, and the server deletes the partitions linked to it. Each
// request waits for the one before it, because a partition can only be linked to a disk
// that is already stored, and queued requests may be delivered in any order.
func renameLegacyRAIDDisks(session *scheduler.Session, disks []Disk, partitions []Partition) error {
	var arrays []Disk
	for _, d := range disks {
		if raidDiskPattern.MatchString(d.Name) {
			arrays = append(arrays, d)
		}
	}
	if len(arrays) == 0 {
		return nil
	}

	diskDef, partitionDef := commitDefs["disks"], commitDefs["partitions"]
	storedDisks, err := fetchRows[Disk](session, diskDef)
	if err != nil {
		return err
	}
	stored := make(map[string]bool)
	legacyID, legacyRows := "", 0
	for _, d := range storedDisks {
		stored[d.Name] = true
		if !isLegacyRAIDDisk(d.Name) {
			continue
		}
		legacyRows++
		if d.Name == legacyRAIDName {
			legacyID = d.ID
		}
	}
	if legacyRows == 0 {
		return nil
	}

	first := firstNumberedArray(arrays)
	rename := legacyID != "" && first != nil && !stored[first.Name]

	var added []any
	for _, d := range arrays {
		if !stored[d.Name] && (!rename || d.Name != first.Name) {
			added = append(added, d.GetData())
		}
	}
	if len(added) > 0 {
		if err := writeRows(session, http.MethodPost, diskDef.URL, added, ""); err != nil {
			return err
		}
	}
	if rename {
		hash := ""
		if legacyRows == 1 { // otherwise the ordinary sync still has rows to delete, and records it then
			hash = computeFingerprint(disks)
		}
		if err := writeRows(session, http.MethodPatch, diskDef.URL+legacyID+"/", first.GetData(), hash); err != nil {
			return err
		}
	}

	return relinkLegacyRAIDPartitions(session, partitionDef, partitions)
}

// relinkLegacyRAIDPartitions links partitions to their array while the legacy disk they
// are linked to is still stored, so that deleting the disk does not delete them.
func relinkLegacyRAIDPartitions(session *scheduler.Session, def commitDef, partitions []Partition) error {
	storedPartitions, err := fetchRows[Partition](session, def)
	if err != nil {
		return err
	}
	current := make(map[string]Partition, len(partitions))
	for _, p := range partitions {
		current[p.Name] = p
	}
	storedPartitions = slices.DeleteFunc(storedPartitions, func(p Partition) bool {
		_, exists := current[p.Name]
		return !exists || !isLegacyRAIDDisk(p.DiskName)
	})
	for i, p := range storedPartitions {
		hash := ""
		if i == len(storedPartitions)-1 {
			hash = computeFingerprint(partitions)
		}
		if err := writeRows(session, http.MethodPatch, def.URL+p.ID+"/", current[p.Name].GetData(), hash); err != nil {
			return err
		}
	}
	return nil
}

// isLegacyRAIDDisk reports whether a stored disk is the shared "md" row or the row of an
// array's partition, such as md0p1.
func isLegacyRAIDDisk(name string) bool {
	base := utils.GetDiskBaseName(name)
	return name == legacyRAIDName || base != name && raidDiskPattern.MatchString(base)
}

// firstNumberedArray returns the array with the lowest number. An md_d array never had the
// legacy name, so it does not take over that row.
func firstNumberedArray(arrays []Disk) *Disk {
	var first *Disk
	lowest := 0
	for i := range arrays {
		m := numberedRAIDPattern.FindStringSubmatch(arrays[i].Name)
		if m == nil {
			continue
		}
		number, err := strconv.Atoi(m[1])
		if err == nil && (first == nil || number < lowest) {
			first, lowest = &arrays[i], number
		}
	}
	return first
}

// snapshotRows returns the rows collected for this sync, or collects them when the sync
// was asked for other categories only.
func snapshotRows[T any](snap syncSnapshot, key string) ([]T, error) {
	data, ok := snap.data[key]
	if !ok {
		var err error
		if data, err = syncerMap[key].Collect(); err != nil {
			return nil, err
		}
	}
	rows, ok := data.([]T)
	if !ok {
		return nil, fmt.Errorf("unexpected data type for %s", key)
	}
	return rows, nil
}

func fetchRows[T any](session *scheduler.Session, def commitDef) ([]T, error) {
	url := utils.JoinPath(def.URL, def.URLSuffix)
	resp, status, err := session.Get(url, scheduler.DefaultRequestTimeout)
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

func writeRows(session *scheduler.Session, method, url string, data any, hash string) error {
	_, status, _, err := session.RequestWithHeaders(method, url, data, scheduler.DefaultRequestTimeout, syncHashHeader(hash))
	if err != nil {
		return err
	}
	if !utils.IsSuccessStatusCode(status) {
		return fmt.Errorf("%s %s returned HTTP %d", method, url, status)
	}
	return nil
}
