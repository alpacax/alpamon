package runner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
)

type storedPartition struct {
	Partition
	diskID string // empty when the partition is linked to no disk
}

// fakeDiskServer keeps disk and partition rows the way the sync API does: deleting a
// disk deletes the partitions linked to it, and a partition that names an unknown disk
// is stored without a link.
type fakeDiskServer struct {
	mu         sync.Mutex
	disks      []Disk
	partitions []storedPartition
	hashes     map[string]string
	nextID     int
	writes     int    // writes to disks and partitions so far
	failWrite  int    // number of the write to fail, 0 for none
	loseReply  bool   // apply the failed write before answering with an error
	slow       string // category whose writes the other one overtakes unless it waits
	diskReads  int
	failReads  bool          // answer every read of the disks with an error
	requests   []string      // "METHOD path body hash" of every write
	stalled    chan struct{} // when set, partition PATCH requests wait until it is closed
	deleted    []string      // names of the deleted rows, with the partitions deleted along with a disk
}

func (f *fakeDiskServer) id() string {
	f.nextID++
	return fmt.Sprintf("new-%d", f.nextID)
}

func (f *fakeDiskServer) diskID(name string) string {
	for _, d := range f.disks {
		if d.Name == name {
			return d.ID
		}
	}
	return ""
}

func (f *fakeDiskServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == syncCheckURL {
		var body struct {
			Hashes map[string]string `json:"hashes"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		defer f.mu.Unlock()
		required := []string{}
		for key, hash := range body.Hashes {
			if f.hashes[key] != hash {
				required = append(required, key)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sync_required": required})
		return
	}
	key, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/proc/"), "/")
	id = strings.TrimSuffix(id, "/")
	if key != "disks" && key != "partitions" {
		w.WriteHeader(http.StatusOK)
		return
	}
	body, _ := io.ReadAll(r.Body) // also lets the server notice a client that gives up
	r.Body = io.NopCloser(bytes.NewReader(body))
	if f.stalled != nil && key == "partitions" && r.Method == http.MethodPatch {
		select {
		case <-f.stalled:
		case <-r.Context().Done():
			return
		}
	}
	if key == f.slow && r.Method != http.MethodGet {
		time.Sleep(20 * time.Millisecond)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodGet {
		if key == "disks" {
			f.diskReads++
			if f.failReads {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		f.list(w, key)
		return
	}
	f.writes++
	f.requests = append(f.requests, strings.Join([]string{r.Method, r.URL.Path, string(body), r.Header.Get("X-Sync-Hash")}, " "))
	refused := f.writes == f.failWrite
	if refused && !f.loseReply {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	status := f.write(r, key, id)
	if hash := r.Header.Get("X-Sync-Hash"); hash != "" && status < 300 {
		f.hashes[key] = hash
	}
	if refused {
		status = http.StatusBadGateway
	}
	w.WriteHeader(status)
}

func (f *fakeDiskServer) list(w http.ResponseWriter, key string) {
	if key == "disks" {
		_ = json.NewEncoder(w).Encode(f.disks)
		return
	}
	rows := []Partition{}
	for _, p := range f.partitions {
		p.DiskName = strings.TrimRight(p.Name, "0123456789") // what the server answers without a link
		for _, d := range f.disks {
			if d.ID == p.diskID {
				p.DiskName = d.Name
			}
		}
		rows = append(rows, p.Partition)
	}
	_ = json.NewEncoder(w).Encode(rows)
}

func (f *fakeDiskServer) write(r *http.Request, key, id string) int {
	decoder := json.NewDecoder(r.Body)
	if r.Method == http.MethodPost {
		if key == "disks" {
			var rows []Disk
			_ = decoder.Decode(&rows)
			for _, d := range rows {
				d.ID = f.id()
				f.disks = append(f.disks, d)
			}
			return http.StatusCreated
		}
		var rows []Partition
		_ = decoder.Decode(&rows)
		for _, p := range rows {
			p.ID = f.id()
			f.partitions = append(f.partitions, storedPartition{p, f.diskID(p.DiskName)})
		}
		return http.StatusCreated
	}

	if key == "disks" {
		i := slices.IndexFunc(f.disks, func(d Disk) bool { return d.ID == id })
		if i < 0 {
			return http.StatusNotFound
		}
		if r.Method == http.MethodDelete {
			f.deleted = append(f.deleted, f.disks[i].Name)
			f.disks = slices.Delete(f.disks, i, i+1)
			f.partitions = slices.DeleteFunc(f.partitions, func(p storedPartition) bool {
				if p.diskID == id {
					f.deleted = append(f.deleted, p.Name)
				}
				return p.diskID == id
			})
			return http.StatusNoContent
		}
		_ = decoder.Decode(&f.disks[i])
		return http.StatusOK
	}
	i := slices.IndexFunc(f.partitions, func(p storedPartition) bool { return p.ID == id })
	if i < 0 {
		return http.StatusNotFound
	}
	if r.Method == http.MethodDelete {
		f.deleted = append(f.deleted, f.partitions[i].Name)
		f.partitions = slices.Delete(f.partitions, i, i+1)
		return http.StatusNoContent
	}
	_ = decoder.Decode(&f.partitions[i].Partition)
	f.partitions[i].diskID = f.diskID(f.partitions[i].DiskName)
	return http.StatusOK
}

// state lists every row as "id name" and "id name on disk", sorted.
func (f *fakeDiskServer) state() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := map[string]string{"": "no disk"}
	var rows []string
	for _, d := range f.disks {
		names[d.ID] = d.Name
		rows = append(rows, d.ID+" "+d.Name)
	}
	for _, p := range f.partitions {
		rows = append(rows, p.ID+" "+p.Name+" on "+names[p.diskID])
	}
	slices.Sort(rows)
	return rows
}

func startDiskSync(t *testing.T, fake *fakeDiskServer, disks []Disk, devices []string) *scheduler.Session {
	t.Helper()
	fake.hashes = map[string]string{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	diskSyncer := syncerMap["disks"].(*multiRowSyncer[Disk])
	collectDisks, readMounts := diskSyncer.collect, listPartitions
	threads := config.GlobalSettings.HTTPThreads
	t.Cleanup(func() {
		diskSyncer.collect, listPartitions = collectDisks, readMounts
		config.GlobalSettings.HTTPThreads = threads
		raidSyncPending = false
	})
	diskSyncer.collect = func() ([]Disk, error) { return disks, nil }
	listPartitions = func(bool) ([]disk.PartitionStat, error) {
		var mounts []disk.PartitionStat
		for _, device := range devices {
			mounts = append(mounts, disk.PartitionStat{Device: device, Mountpoint: "/mnt/" + device, Fstype: "ext4"})
		}
		return mounts, nil
	}
	raidSyncPending = false
	config.GlobalSettings.HTTPThreads = 4 // the default, so queued writes can overtake each other

	session := &scheduler.Session{BaseURL: srv.URL, Client: srv.Client()}
	rm := scheduler.StartReporters(session, agent.NewContextManager())
	t.Cleanup(func() { _ = rm.Shutdown(5 * time.Second) })
	return session
}

// assertRowsSettled checks that a sync has no row left to add or delete. An unlinked
// partition is still sent again, because the server answers with a name of its own.
func assertRowsSettled(t *testing.T, session *scheduler.Session, disks []Disk, partitions []Partition) {
	t.Helper()
	storedDisks, err := fetchRows[Disk](session, commitDefs["disks"], time.Now().Add(time.Minute))
	require.NoError(t, err)
	assert.False(t, needsOrderedSync(disks, storedDisks))
	writes, deletes := diffRows(commitDefs["disks"], disks, storedDisks, nil)
	assert.Empty(t, append(writes, deletes...))
	if partitions == nil {
		return
	}
	storedPartitions, err := fetchRows[Partition](session, commitDefs["partitions"], time.Now().Add(time.Minute))
	require.NoError(t, err)
	writes, deletes = diffRows(commitDefs["partitions"], partitions, storedPartitions, nil)
	assert.Empty(t, deletes)
	for _, w := range writes {
		assert.Equal(t, http.MethodPatch, w.method)
	}
}

func diskRow(id, name string) Disk { return Disk{ID: id, Name: name} }

func storedOn(id, device, diskID string) storedPartition {
	return storedPartition{
		Partition{ID: id, Name: device, Fstype: "ext4", MountPoints: []string{"/mnt/" + device}}, diskID,
	}
}

func TestSyncRAIDDisks(t *testing.T) {
	both, disksOnly := []string{"disks", "partitions"}, []string{"disks"}
	tests := []struct {
		name     string
		keys     []string // categories of the first sync, both when empty
		remote   []Disk
		remoteOn []storedPartition
		disks    []Disk
		devices  []string
		want     []string
	}{
		{
			name:   "two arrays, one partitioned",
			remote: []Disk{diskRow("d1", "md"), diskRow("d2", "md0p1"), diskRow("d3", "sda")},
			remoteOn: []storedPartition{
				storedOn("p1", "/dev/md0p1", "d1"), storedOn("p2", "/dev/md1", "d1"), storedOn("p3", "/dev/sda1", "d3"),
			},
			disks: []Disk{diskRow("", "md0"), diskRow("", "md1"), diskRow("", "sda")},
			devices: []string{
				"/dev/md0p1", "/dev/md1", "/dev/sda1",
			},
			want: []string{
				"d1 md0", "d3 sda", "new-1 md1",
				"p1 /dev/md0p1 on md0", "p2 /dev/md1 on md1", "p3 /dev/sda1 on sda",
			},
		},
		{
			name:     "one array, so its partition needs no change",
			remote:   []Disk{diskRow("d1", "md")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/md0", "d1")},
			disks:    []Disk{diskRow("", "md0")},
			devices:  []string{"/dev/md0"},
			want:     []string{"d1 md0", "p1 /dev/md0 on md0"},
		},
		{
			name:     "the lowest number, not the first by text",
			remote:   []Disk{diskRow("d1", "md")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/md2", "d1"), storedOn("p2", "/dev/md10", "d1")},
			disks:    []Disk{diskRow("", "md10"), diskRow("", "md2")},
			devices:  []string{"/dev/md10", "/dev/md2"},
			want:     []string{"d1 md2", "new-1 md10", "p1 /dev/md2 on md2", "p2 /dev/md10 on md10"},
		},
		{
			name:     "a partition linked to a partition's own disk row",
			remote:   []Disk{diskRow("d1", "md_d0"), diskRow("d2", "md_d0p1")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/md_d0p1", "d2")},
			disks:    []Disk{diskRow("", "md_d0")},
			devices:  []string{"/dev/md_d0p1"},
			want:     []string{"d1 md_d0", "p1 /dev/md_d0p1 on md_d0"},
		},
		{
			name:     "the new name is already stored",
			remote:   []Disk{diskRow("d1", "md"), diskRow("d2", "md0")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/md0", "d1")},
			disks:    []Disk{diskRow("", "md0")},
			devices:  []string{"/dev/md0"},
			want:     []string{"d2 md0", "p1 /dev/md0 on md0"},
		},
		{
			name:     "a link that cannot be resolved while the old name is deleted",
			remote:   []Disk{diskRow("d1", "md"), diskRow("d2", "md0")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/md/alpamon-test-gone", "d1")},
			disks:    []Disk{diskRow("", "md0")},
			devices:  []string{"/dev/md/alpamon-test-gone"},
			want:     []string{"d2 md0", "p1 /dev/md/alpamon-test-gone on no disk"},
		},
		{
			name:     "disks only, two arrays on the old name",
			keys:     disksOnly,
			remote:   []Disk{diskRow("d1", "md")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/md0", "d1"), storedOn("p2", "/dev/md1", "d1")},
			disks:    []Disk{diskRow("", "md0"), diskRow("", "md1")},
			devices:  []string{"/dev/md0", "/dev/md1"},
			want:     []string{"d1 md0", "new-1 md1", "p1 /dev/md0 on md0", "p2 /dev/md1 on md1"},
		},
		{
			name:     "disks only, a partition that is not stored yet",
			keys:     disksOnly,
			remote:   []Disk{diskRow("d1", "md_d0"), diskRow("d2", "md_d0p1")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/md_d0p1", "d2")},
			disks:    []Disk{diskRow("", "md_d0")},
			devices:  []string{"/dev/md_d0p1", "/dev/md_d0p2"},
			want:     []string{"d1 md_d0", "new-1 /dev/md_d0p2 on md_d0", "p1 /dev/md_d0p1 on md_d0"},
		},
		{
			name:     "disks only, an array that got a new number",
			keys:     disksOnly,
			remote:   []Disk{diskRow("d1", "md127"), diskRow("d2", "md0")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/md/alpamon-test-gone", "d1")},
			disks:    []Disk{diskRow("", "md0")},
			devices:  []string{"/dev/md/alpamon-test-gone"},
			want:     []string{"d2 md0", "p1 /dev/md/alpamon-test-gone on no disk"},
		},
		{
			name:     "a new array without old names",
			remote:   []Disk{diskRow("d1", "md0")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/md0", "d1")},
			disks:    []Disk{diskRow("", "md0"), diskRow("", "md1")},
			devices:  []string{"/dev/md0", "/dev/md1"},
			want:     []string{"d1 md0", "new-1 md1", "new-2 /dev/md1 on md1", "p1 /dev/md0 on md0"},
		},
	}

	runs := []struct {
		slow      string
		failWrite int
		loseReply bool
	}{
		{"disks", 0, false}, {"partitions", 0, false},
		{"disks", 1, false}, {"disks", 2, false}, {"disks", 3, false},
		{"disks", 1, true}, {"disks", 2, true}, {"disks", 3, true},
	}
	for _, tt := range tests {
		for _, run := range runs {
			name := fmt.Sprintf("%s/slow %s/fail write %d/applied %t", tt.name, run.slow, run.failWrite, run.loseReply)
			t.Run(name, func(t *testing.T) {
				fake := &fakeDiskServer{
					disks: slices.Clone(tt.remote), partitions: slices.Clone(tt.remoteOn),
					failWrite: run.failWrite, loseReply: run.loseReply, slow: run.slow,
				}
				session := startDiskSync(t, fake, tt.disks, tt.devices)

				keys := both
				if tt.keys != nil {
					keys = tt.keys
				}
				SyncSystemInfo(session, keys)
				if run.failWrite == 0 && tt.keys != nil {
					assert.Equal(t, tt.want, fake.state(), "the first sync leaves nothing for a later one")
				}
				require.Eventually(t, func() bool {
					SyncSystemInfo(session, keys)
					return slices.Equal(tt.want, fake.state())
				}, 5*time.Second, 100*time.Millisecond, "want %v", tt.want)

				partitions, err := getPartitions()
				require.NoError(t, err)
				fake.mu.Lock()
				assert.Equal(t, computeFingerprint(tt.disks), fake.hashes["disks"], "the server would keep asking for disks")
				assert.Equal(t, computeFingerprint(partitions), fake.hashes["partitions"], "the server would keep asking for partitions")
				fake.hashes = map[string]string{} // the server asks for every category again
				fake.mu.Unlock()
				SyncSystemInfo(session, both)
				assert.Equal(t, tt.want, fake.state())
				assertRowsSettled(t, session, tt.disks, partitions)
			})
		}
	}
}

// Without the mounted partitions the sync cannot tell which rows to keep.
func TestSyncRAIDDisksWaitsForThePartitionList(t *testing.T) {
	fake := &fakeDiskServer{
		disks:      []Disk{diskRow("d1", "md_d0"), diskRow("d2", "md_d0p1")},
		partitions: []storedPartition{storedOn("p1", "/dev/md_d0p1", "d2")},
	}
	session := startDiskSync(t, fake, []Disk{diskRow("", "md_d0")}, nil)
	listPartitions = func(bool) ([]disk.PartitionStat, error) { return nil, errors.New("mounts unreadable") }

	SyncSystemInfo(session, []string{"disks"})
	assert.Equal(t, []string{"d1 md_d0", "d2 md_d0p1", "p1 /dev/md_d0p1 on md_d0p1"}, fake.state())
	assert.True(t, raidSyncPending, "disks were left to the ordinary sync")
}

// A disk that appears while the sync collects data must be stored with its partition.
func TestSyncRAIDDisksReadsDisksAfterPartitions(t *testing.T) {
	fake := &fakeDiskServer{
		disks:      []Disk{diskRow("d1", "md")},
		partitions: []storedPartition{storedOn("p1", "/dev/md0", "d1")},
	}
	disks := []Disk{diskRow("", "md0")}
	session := startDiskSync(t, fake, nil, nil)
	syncerMap["disks"].(*multiRowSyncer[Disk]).collect = func() ([]Disk, error) { return disks, nil }
	listPartitions = func(bool) ([]disk.PartitionStat, error) {
		disks = []Disk{diskRow("", "md0"), diskRow("", "sdb")}
		return []disk.PartitionStat{
			{Device: "/dev/md0", Mountpoint: "/mnt//dev/md0", Fstype: "ext4"},
			{Device: "/dev/sdb1", Mountpoint: "/new", Fstype: "ext4"},
		}, nil
	}

	SyncSystemInfo(session, []string{"disks"})
	assert.Equal(t, []string{"d1 md0", "new-1 sdb", "new-2 /dev/sdb1 on sdb", "p1 /dev/md0 on md0"}, fake.state())
}

// The ordinary sync deletes by the list collected first, so that list has to decide too.
func TestSyncRAIDDisksChecksTheListTheSyncUses(t *testing.T) {
	fake := &fakeDiskServer{
		disks:      []Disk{diskRow("d1", "md0")},
		partitions: []storedPartition{storedOn("p1", "/dev/md0", "d1")},
	}
	session := startDiskSync(t, fake, nil, []string{"/dev/md0"})
	reads := 0
	syncerMap["disks"].(*multiRowSyncer[Disk]).collect = func() ([]Disk, error) {
		reads++
		if reads == 1 {
			return []Disk{diskRow("", "md127")}, nil
		}
		return []Disk{diskRow("", "md0")}, nil
	}

	SyncSystemInfo(session, []string{"disks"})
	assert.Equal(t, []string{"d1 md0", "p1 /dev/md0 on md0"}, fake.state())
	fake.mu.Lock()
	defer fake.mu.Unlock()
	assert.Contains(t, fake.hashes, "partitions", "the ordinary sync ran, and it deletes by the outdated list")
}

// A host whose disks cannot be read still reports its partitions, as before.
func TestSyncReportsPartitionsWithoutADiskList(t *testing.T) {
	fake := &fakeDiskServer{}
	session := startDiskSync(t, fake, nil, []string{"/dev/sda1"})
	syncerMap["disks"].(*multiRowSyncer[Disk]).collect = func() ([]Disk, error) { return nil, errors.New("disks unreadable") }

	SyncSystemInfo(session, []string{"partitions"})
	require.Eventually(t, func() bool { return slices.Equal([]string{"new-1 /dev/sda1 on no disk"}, fake.state()) },
		5*time.Second, 10*time.Millisecond, "the partition was not reported")
}

// An array can start between the first disk list and the sync that deletes by it.
func TestSyncRAIDDisksKeepsAnArrayThatJustStarted(t *testing.T) {
	fake := &fakeDiskServer{
		disks:      []Disk{diskRow("d1", "md"), diskRow("d2", "sda")},
		partitions: []storedPartition{storedOn("p1", "/dev/md0", "d1")},
	}
	session := startDiskSync(t, fake, nil, []string{"/dev/md0"})
	reads := 0
	syncerMap["disks"].(*multiRowSyncer[Disk]).collect = func() ([]Disk, error) {
		reads++
		if reads == 1 {
			return []Disk{diskRow("", "sda")}, nil
		}
		return []Disk{diskRow("", "md0"), diskRow("", "sda")}, nil
	}

	SyncSystemInfo(session, []string{"disks"})
	assert.Equal(t, []string{"d1 md0", "d2 sda", "p1 /dev/md0 on md0"}, fake.state())
	assertRowsSettled(t, session, []Disk{diskRow("", "md0"), diskRow("", "sda")}, nil)
}

// The new name may not be stored yet, and naming an unknown disk removes the link.
func TestSyncKeepsRAIDLinksWithoutADiskList(t *testing.T) {
	fake := &fakeDiskServer{
		disks:      []Disk{diskRow("d1", "md")},
		partitions: []storedPartition{storedOn("p1", "/dev/md0", "d1")},
	}
	session := startDiskSync(t, fake, nil, []string{"/dev/md0"})
	syncerMap["disks"].(*multiRowSyncer[Disk]).collect = func() ([]Disk, error) { return nil, errors.New("disks unreadable") }

	SyncSystemInfo(session, []string{"partitions"})
	assert.Equal(t, []string{"d1 md", "p1 /dev/md0 on md"}, fake.state())
	assert.True(t, raidSyncPending, "partitions were left to the ordinary sync")
}

// Without RAID, partitions do not wait for the stored disks.
func TestSyncWithoutRAIDKeepsPartitionsIndependent(t *testing.T) {
	for _, tt := range []struct {
		name      string
		keys      []string
		diskReads int
	}{
		{"partitions only", []string{"partitions"}, 0},
		{"both", []string{"disks", "partitions"}, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeDiskServer{disks: []Disk{diskRow("d1", "sda")}, failReads: true}
			session := startDiskSync(t, fake, []Disk{diskRow("", "sda")}, []string{"/dev/sda1"})

			SyncSystemInfo(session, tt.keys)
			assert.False(t, raidSyncPending, "the next sync would be an ordered one")
			require.Eventually(t, func() bool {
				return slices.Equal([]string{"d1 sda", "new-1 /dev/sda1 on sda"}, fake.state())
			}, 5*time.Second, 10*time.Millisecond, "the partition was not reported")
			fake.mu.Lock()
			defer fake.mu.Unlock()
			assert.Equal(t, tt.diskReads, fake.diskReads)
		})
	}
}

// hostArrays plays a host whose arrays change right after a given read of its lists.
type hostArrays struct {
	before, after []string // devices, each its own disk
	changeAfter   int
	reads         int
}

func (h *hostArrays) devices() []string {
	h.reads++
	if h.reads <= h.changeAfter {
		return h.before
	}
	return h.after
}

func (h *hostArrays) install() {
	syncerMap["disks"].(*multiRowSyncer[Disk]).collect = func() ([]Disk, error) {
		var disks []Disk
		for _, name := range h.devices() {
			disks = append(disks, diskRow("", name))
		}
		return disks, nil
	}
	listPartitions = func(bool) ([]disk.PartitionStat, error) {
		var mounts []disk.PartitionStat
		for _, name := range h.devices() {
			device := "/dev/" + name
			mounts = append(mounts, disk.PartitionStat{Device: device, Mountpoint: "/mnt/" + device, Fstype: "ext4"})
		}
		return mounts, nil
	}
}

// The two lists cannot be read at the same moment. The partition of an array that starts
// between the reads is linked by the next sync, and keeps its row.
func TestNextSyncLinksAnArrayThatStartsBetweenTheReads(t *testing.T) {
	for _, slow := range []string{"disks", "partitions"} {
		t.Run("slow "+slow, func(t *testing.T) {
			fake := &fakeDiskServer{
				disks:      []Disk{diskRow("d1", "sdb")},
				partitions: []storedPartition{storedOn("p1", "/dev/sdb", "d1")},
				slow:       slow,
			}
			session := startDiskSync(t, fake, nil, nil)
			(&hostArrays{before: []string{"sdb"}, after: []string{"md0", "sdb"}, changeAfter: 1}).install()

			keys := []string{"disks", "partitions"}
			SyncSystemInfo(session, keys)
			require.Eventually(t, func() bool { return len(fake.state()) == 3 }, 5*time.Second, 10*time.Millisecond)
			assert.Equal(t, []string{"d1 sdb", "new-1 /dev/md0 on no disk", "p1 /dev/sdb on sdb"}, fake.state())

			SyncSystemInfo(session, keys)
			assert.Equal(t, []string{"d1 sdb", "new-1 /dev/md0 on md0", "new-2 md0", "p1 /dev/sdb on sdb"}, fake.state())
			fake.mu.Lock()
			defer fake.mu.Unlock()
			assert.Empty(t, fake.deleted)
		})
	}
}

// An array that is back before or after the partitions are read keeps its rows.
func TestSyncKeepsAnArrayThatComesBackDuringTheReads(t *testing.T) {
	for _, stored := range []string{"md0", "md"} {
		for changeAfter := range 3 {
			t.Run(fmt.Sprintf("stored as %s/back after read %d", stored, changeAfter), func(t *testing.T) {
				fake := &fakeDiskServer{
					disks:      []Disk{diskRow("d1", stored), diskRow("d2", "sdb")},
					partitions: []storedPartition{storedOn("p1", "/dev/md0", "d1"), storedOn("p2", "/dev/sdb", "d2")},
				}
				session := startDiskSync(t, fake, nil, nil)
				(&hostArrays{before: []string{"sdb"}, after: []string{"md0", "sdb"}, changeAfter: changeAfter}).install()

				want := []string{"d1 md0", "d2 sdb", "p1 /dev/md0 on md0", "p2 /dev/sdb on sdb"}
				for range 2 {
					SyncSystemInfo(session, []string{"disks", "partitions"})
					assert.Equal(t, want, fake.state())
				}
				assertRowsSettled(t, session, []Disk{diskRow("", "md0"), diskRow("", "sdb")}, nil)
				fake.mu.Lock()
				defer fake.mu.Unlock()
				assert.Empty(t, fake.deleted)
			})
		}
	}
}

// The rows of the other disks stay when an array stops, whichever list is read next.
func TestSyncKeepsOtherRowsWhenAnArrayStops(t *testing.T) {
	remotes := map[string]*fakeDiskServer{
		"new names": {
			disks: []Disk{diskRow("d0", "md0"), diskRow("d1", "md1"), diskRow("d2", "sdb")},
			partitions: []storedPartition{
				storedOn("p0", "/dev/md0", "d0"), storedOn("p1", "/dev/md1", "d1"), storedOn("p2", "/dev/sdb", "d2"),
			},
		},
		"old name": {
			disks: []Disk{diskRow("d1", "md"), diskRow("d2", "sdb")},
			partitions: []storedPartition{
				storedOn("p0", "/dev/md0", "d1"), storedOn("p1", "/dev/md1", "d1"), storedOn("p2", "/dev/sdb", "d2"),
			},
		},
	}
	for name, remote := range remotes {
		for _, keys := range [][]string{{"disks", "partitions"}, {"disks"}, {"partitions"}} {
			for changeAfter := range 5 {
				t.Run(fmt.Sprintf("%s/%v/after read %d", name, keys, changeAfter), func(t *testing.T) {
					fake := &fakeDiskServer{disks: slices.Clone(remote.disks), partitions: slices.Clone(remote.partitions)}
					session := startDiskSync(t, fake, nil, nil)
					(&hostArrays{before: []string{"md0", "md1", "sdb"}, after: []string{"md1", "sdb"}, changeAfter: changeAfter}).install()

					require.Eventually(t, func() bool {
						SyncSystemInfo(session, keys)
						SyncSystemInfo(session, []string{"disks", "partitions"})
						state := fake.state()
						return slices.Contains(state, "p1 /dev/md1 on md1") && slices.Contains(state, "p2 /dev/sdb on sdb") &&
							!slices.ContainsFunc(state, func(row string) bool { return strings.Contains(row, "md0") })
					}, 5*time.Second, 20*time.Millisecond, "the stopped array stayed, or another one lost its link")
					fake.mu.Lock()
					defer fake.mu.Unlock()
					for _, name := range fake.deleted {
						assert.Contains(t, []string{"md0", "/dev/md0"}, name, "a row of a disk that is still there was deleted")
					}
				})
			}
		}
	}
}

// Every write a host without RAID sends, as it was before arrays were handled.
func TestSyncWithoutRAIDSendsTheSameRequests(t *testing.T) {
	fake := &fakeDiskServer{
		disks:      []Disk{diskRow("d1", "sda"), diskRow("d2", "sdc")},
		partitions: []storedPartition{storedOn("p1", "/dev/sda1", "d1"), storedOn("p2", "/dev/sda9", "d1")},
	}
	disks := []Disk{diskRow("", "nvme0n1"), diskRow("", "sda")}
	session := startDiskSync(t, fake, disks, []string{"/dev/nvme0n1p1", "/dev/sda1"})
	partitions, err := getPartitions()
	require.NoError(t, err)

	SyncSystemInfo(session, []string{"disks", "partitions"})
	body := func(v any) string {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		return string(b)
	}
	diskHash, partitionHash := computeFingerprint(disks), computeFingerprint(partitions)
	want := []string{
		"DELETE /api/proc/disks/d2/  " + diskHash,
		"DELETE /api/proc/partitions/p2/  " + partitionHash,
		"POST /api/proc/disks/ " + body([]any{disks[0].GetData()}) + " " + diskHash,
		"POST /api/proc/partitions/ " + body([]any{partitions[0].GetData()}) + " " + partitionHash,
	}
	sent := func() []string {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return slices.Sorted(slices.Values(fake.requests))
	}
	require.Eventually(t, func() bool { return len(sent()) >= len(want) }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, want, sent())
}

// A failed read is not an empty host. The names already match here, as after a restart
// between the rename and the partition updates.
func TestSyncKeepsPartitionsWhenTheMountsCannotBeRead(t *testing.T) {
	for _, name := range []string{"md0", "sda"} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeDiskServer{
				disks:      []Disk{diskRow("d1", name)},
				partitions: []storedPartition{storedOn("p1", "/dev/"+name, "d1")},
			}
			session := startDiskSync(t, fake, []Disk{diskRow("", name)}, nil)
			listPartitions = func(bool) ([]disk.PartitionStat, error) { return nil, errors.New("mounts unreadable") }

			assert.NotContains(t, collectSnapshot([]string{"disks", "partitions"}).data, "partitions",
				"the ordinary sync would delete by this list")
			SyncSystemInfo(session, []string{"disks", "partitions"})
			assert.Equal(t, []string{"d1 " + name, "p1 /dev/" + name + " on " + name}, fake.state())
		})
	}
}

// Other categories do not wait for a server that answers partition updates too slowly.
func TestSyncRAIDDisksGivesOtherSyncsATurn(t *testing.T) {
	fake := &fakeDiskServer{
		disks:      []Disk{diskRow("d1", "md")},
		partitions: []storedPartition{storedOn("p1", "/dev/md0", "d1"), storedOn("p2", "/dev/md1", "d1")},
		stalled:    make(chan struct{}),
	}
	session := startDiskSync(t, fake, []Disk{diskRow("", "md0"), diskRow("", "md1")}, []string{"/dev/md0", "/dev/md1"})
	setRAIDSyncTimeout(t, 300*time.Millisecond)

	raidDone, usersDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(raidDone)
		SyncSystemInfo(session, []string{"disks", "partitions"})
	}()
	require.Eventually(t, func() bool { return slices.Contains(fake.state(), "d1 md0") }, 5*time.Second, 5*time.Millisecond)
	go func() {
		defer close(usersDone)
		SyncSystemInfo(session, []string{"users"})
	}()
	select {
	case <-usersDone:
	case <-time.After(5 * time.Second):
		t.Error("the users sync waited for the partition updates")
	}
	close(fake.stalled)
	<-raidDone
	<-usersDone

	SyncSystemInfo(session, []string{"disks", "partitions"}) // continues from the stored rows
	assert.Equal(t, []string{"d1 md0", "new-1 md1", "p1 /dev/md0 on md0", "p2 /dev/md1 on md1"}, fake.state())
}

func setRAIDSyncTimeout(t *testing.T, timeout time.Duration) {
	previous := raidSyncTimeout
	t.Cleanup(func() { raidSyncTimeout = previous })
	raidSyncTimeout = timeout
}

// A partition can be unmounted for a moment. Only a sync that was asked for partitions
// may delete its row; a disks-only sync leaves it, and leaves the category unfinished.
func TestSyncRAIDDisksLeavesUnmountedPartitionsToAPartitionSync(t *testing.T) {
	disksOnly, both := []string{"disks"}, []string{"disks", "partitions"}
	tests := []struct {
		name      string
		remote    []Disk
		remoteOn  []storedPartition
		disks     []Disk
		mounted   []string // while the first sync runs
		unmounted []string // back before the full sync when remount is set
		failWrite int
		first     []string // state after the disks-only sync, not checked when a write fails
		remount   bool
		want      []string // state after the full sync
	}{
		{
			name:     "on another disk, mounted again",
			remote:   []Disk{diskRow("d1", "md"), diskRow("d2", "sdb")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/sdb1", "d2"), storedOn("p2", "/dev/md0", "d1"), storedOn("p3", "/dev/md1", "d1")},
			disks:    []Disk{diskRow("", "md0"), diskRow("", "md1"), diskRow("", "sdb")},
			mounted:  []string{"/dev/md0", "/dev/md1"}, unmounted: []string{"/dev/sdb1"},
			first:   []string{"d1 md0", "d2 sdb", "new-1 md1", "p1 /dev/sdb1 on sdb", "p2 /dev/md0 on md0", "p3 /dev/md1 on md1"},
			remount: true,
			want:    []string{"d1 md0", "d2 sdb", "new-1 md1", "p1 /dev/sdb1 on sdb", "p2 /dev/md0 on md0", "p3 /dev/md1 on md1"},
		},
		{
			name:     "on another disk, not mounted again",
			remote:   []Disk{diskRow("d1", "md"), diskRow("d2", "sdb")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/sdb1", "d2"), storedOn("p2", "/dev/md0", "d1")},
			disks:    []Disk{diskRow("", "md0"), diskRow("", "sdb")},
			mounted:  []string{"/dev/md0"}, unmounted: []string{"/dev/sdb1"},
			first: []string{"d1 md0", "d2 sdb", "p1 /dev/sdb1 on sdb", "p2 /dev/md0 on md0"},
			want:  []string{"d1 md0", "d2 sdb", "p2 /dev/md0 on md0"},
		},
		{
			name:      "on an array whose old disk row is deleted",
			remote:    []Disk{diskRow("d1", "md_d0"), diskRow("d2", "md_d0p1")},
			remoteOn:  []storedPartition{storedOn("p1", "/dev/md_d0p1", "d2")},
			disks:     []Disk{diskRow("", "md_d0")},
			unmounted: []string{"/dev/md_d0p1"},
			first:     []string{"d1 md_d0", "p1 /dev/md_d0p1 on md_d0"},
			remount:   true,
			want:      []string{"d1 md_d0", "p1 /dev/md_d0p1 on md_d0"},
		},
		{
			name:     "on an array that is gone",
			remote:   []Disk{diskRow("d1", "md0"), diskRow("d2", "md127")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/md127", "d2"), storedOn("p2", "/dev/md0", "d1")},
			disks:    []Disk{diskRow("", "md0")},
			mounted:  []string{"/dev/md0"}, unmounted: []string{"/dev/md127"},
			first: []string{"d1 md0", "p2 /dev/md0 on md0"},
			want:  []string{"d1 md0", "p2 /dev/md0 on md0"},
		},
		{
			name:     "after a failed write and a retry",
			remote:   []Disk{diskRow("d1", "md"), diskRow("d2", "sdb")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/sdb1", "d2"), storedOn("p2", "/dev/md1", "d1")},
			disks:    []Disk{diskRow("", "md0"), diskRow("", "md1"), diskRow("", "sdb")},
			mounted:  []string{"/dev/md1"}, unmounted: []string{"/dev/sdb1"},
			failWrite: 3,
			first:     []string{"d1 md0", "d2 sdb", "new-1 md1", "p1 /dev/sdb1 on sdb", "p2 /dev/md1 on md1"},
			remount:   true,
			want:      []string{"d1 md0", "d2 sdb", "new-1 md1", "p1 /dev/sdb1 on sdb", "p2 /dev/md1 on md1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeDiskServer{disks: slices.Clone(tt.remote), partitions: slices.Clone(tt.remoteOn), failWrite: tt.failWrite}
			session := startDiskSync(t, fake, tt.disks, tt.mounted)
			SyncSystemInfo(session, disksOnly)
			if tt.failWrite > 0 {
				require.True(t, raidSyncPending)
				SyncSystemInfo(session, disksOnly)
			}
			assert.Equal(t, tt.first, fake.state())

			if tt.remount {
				readMounted := listPartitions
				listPartitions = func(all bool) ([]disk.PartitionStat, error) {
					mounts, err := readMounted(all)
					for _, device := range tt.unmounted {
						mounts = append(mounts, disk.PartitionStat{Device: device, Mountpoint: "/mnt/" + device, Fstype: "ext4"})
					}
					return mounts, err
				}
			}
			SyncSystemInfo(session, both)
			require.Eventually(t, func() bool { return slices.Equal(tt.want, fake.state()) }, 5*time.Second, 10*time.Millisecond, "want %v", tt.want)
		})
	}
}

// The completion hash follows the rows: it is withheld while a delete is put off.
func TestSyncRAIDDisksWithholdsTheHashOfAPutOffDelete(t *testing.T) {
	for _, tt := range []struct {
		name     string
		keys     []string
		known    bool // the server already has the hash of the partitions collected first
		deletes  bool
		complete bool
	}{
		{"disks only", []string{"disks"}, false, false, false},
		{"both, and the server asks for disks only", []string{"disks", "partitions"}, true, false, false},
		{"both", []string{"disks", "partitions"}, false, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeDiskServer{
				disks:      []Disk{diskRow("d1", "md"), diskRow("d2", "sdb")},
				partitions: []storedPartition{storedOn("p1", "/dev/sdb1", "d2"), storedOn("p2", "/dev/md0", "d1")},
			}
			session := startDiskSync(t, fake, []Disk{diskRow("", "md0"), diskRow("", "sdb")}, []string{"/dev/md0"})
			without := listPartitions
			before := ""
			if tt.known {
				all := func(bool) ([]disk.PartitionStat, error) {
					mounts, err := without(true)
					return append(mounts, disk.PartitionStat{Device: "/dev/sdb1", Mountpoint: "/mnt//dev/sdb1", Fstype: "ext4"}), err
				}
				reads := 0
				listPartitions = all
				partitions, err := getPartitions()
				require.NoError(t, err)
				before = computeFingerprint(partitions)
				fake.hashes["partitions"] = before
				listPartitions = func(b bool) ([]disk.PartitionStat, error) {
					if reads++; reads == 1 {
						return all(b)
					}
					return without(b)
				}
			}

			SyncSystemInfo(session, tt.keys)
			assert.Equal(t, tt.deletes, !slices.Contains(fake.state(), "p1 /dev/sdb1 on sdb"))
			fake.mu.Lock()
			defer fake.mu.Unlock()
			listPartitions = without
			partitions, err := getPartitions()
			require.NoError(t, err)
			if tt.complete {
				assert.Equal(t, computeFingerprint(partitions), fake.hashes["partitions"])
			} else {
				assert.Equal(t, before, fake.hashes["partitions"], "the next full sync would not compare the partitions")
			}
		})
	}
}

// A disk can be missing from one read. Only a sync that was asked for disks may delete
// its row, because the partitions linked to it are deleted with it.
func TestSyncRAIDDisksLeavesMissingDisksToADiskSync(t *testing.T) {
	partitionsOnly, both := []string{"partitions"}, []string{"disks", "partitions"}
	withSDB := []Disk{diskRow("", "md0"), diskRow("", "md1"), diskRow("", "sdb")}
	withoutSDB := withSDB[:2]
	mounted := []string{"/dev/md0", "/dev/md1", "/dev/sdb1"}
	tests := []struct {
		name      string
		remote    []Disk
		remoteOn  []storedPartition
		seen      []Disk // while the first sync runs
		seenLater []Disk // during the full sync
		mounted   []string
		failWrite int
		first     []string
		complete  bool // the first sync may record the disks hash
		want      []string
	}{
		{
			name:     "another disk that is back later",
			remote:   []Disk{diskRow("d1", "md"), diskRow("d2", "sdb")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/sdb1", "d2"), storedOn("p2", "/dev/md0", "d1"), storedOn("p3", "/dev/md1", "d1")},
			seen:     withoutSDB, seenLater: withSDB, mounted: mounted,
			first: []string{"d1 md0", "d2 sdb", "new-1 md1", "p1 /dev/sdb1 on sdb", "p2 /dev/md0 on md0", "p3 /dev/md1 on md1"},
			want:  []string{"d1 md0", "d2 sdb", "new-1 md1", "p1 /dev/sdb1 on sdb", "p2 /dev/md0 on md0", "p3 /dev/md1 on md1"},
		},
		{
			name:     "another disk, after a failed write and a retry",
			remote:   []Disk{diskRow("d1", "md"), diskRow("d2", "sdb")},
			remoteOn: []storedPartition{storedOn("p1", "/dev/sdb1", "d2"), storedOn("p2", "/dev/md0", "d1"), storedOn("p3", "/dev/md1", "d1")},
			seen:     withoutSDB, seenLater: withSDB, mounted: mounted, failWrite: 3,
			first: []string{"d1 md0", "d2 sdb", "new-1 md1", "p1 /dev/sdb1 on sdb", "p2 /dev/md0 on md0", "p3 /dev/md1 on md1"},
			want:  []string{"d1 md0", "d2 sdb", "new-1 md1", "p1 /dev/sdb1 on sdb", "p2 /dev/md0 on md0", "p3 /dev/md1 on md1"},
		},
		{
			name:     "another disk that is gone",
			remote:   []Disk{diskRow("d1", "md"), diskRow("d2", "sdb")},
			remoteOn: []storedPartition{storedOn("p2", "/dev/md0", "d1")},
			seen:     withoutSDB, seenLater: withoutSDB, mounted: mounted[:1],
			first: []string{"d1 md0", "d2 sdb", "new-1 md1", "p2 /dev/md0 on md0"},
			want:  []string{"d1 md0", "new-1 md1", "p2 /dev/md0 on md0"},
		},
		{
			name:     "old names",
			remote:   []Disk{diskRow("d1", "md"), diskRow("d2", "md0"), diskRow("d3", "md0p1"), diskRow("d4", "md1")},
			remoteOn: []storedPartition{storedOn("p2", "/dev/md0", "d1"), storedOn("p3", "/dev/md1", "d1")},
			seen:     withoutSDB, seenLater: withoutSDB, mounted: mounted[:2],
			first: []string{"d1 md", "d2 md0", "d3 md0p1", "d4 md1", "p2 /dev/md0 on md0", "p3 /dev/md1 on md1"},
			want:  []string{"d2 md0", "d4 md1", "p2 /dev/md0 on md0", "p3 /dev/md1 on md1"},
		},
		{
			name:     "nothing to delete",
			remote:   []Disk{diskRow("d1", "md")},
			remoteOn: []storedPartition{storedOn("p2", "/dev/md0", "d1")},
			seen:     withoutSDB, seenLater: withoutSDB, mounted: mounted[:1],
			first: []string{"d1 md0", "new-1 md1", "p2 /dev/md0 on md0"}, complete: true,
			want: []string{"d1 md0", "new-1 md1", "p2 /dev/md0 on md0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeDiskServer{disks: slices.Clone(tt.remote), partitions: slices.Clone(tt.remoteOn), failWrite: tt.failWrite}
			session := startDiskSync(t, fake, nil, tt.mounted)
			seen := tt.seen
			syncerMap["disks"].(*multiRowSyncer[Disk]).collect = func() ([]Disk, error) { return seen, nil }

			SyncSystemInfo(session, partitionsOnly)
			if tt.failWrite > 0 {
				require.True(t, raidSyncPending)
				SyncSystemInfo(session, partitionsOnly)
			}
			assert.Equal(t, tt.first, fake.state())
			fake.mu.Lock()
			_, recorded := fake.hashes["disks"]
			fake.mu.Unlock()
			assert.Equal(t, tt.complete, recorded, "the disks hash must wait for the deletes")

			seen = tt.seenLater
			SyncSystemInfo(session, both)
			require.Eventually(t, func() bool { return slices.Equal(tt.want, fake.state()) }, 5*time.Second, 10*time.Millisecond, "want %v", tt.want)
		})
	}
}
