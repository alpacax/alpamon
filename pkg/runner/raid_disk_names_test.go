package runner

import (
	"encoding/json"
	"errors"
	"fmt"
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
	failReads  bool // answer every read of the disks with an error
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
			f.disks = slices.Delete(f.disks, i, i+1)
			f.partitions = slices.DeleteFunc(f.partitions, func(p storedPartition) bool { return p.diskID == id })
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
				assert.Never(t, func() bool { return !slices.Equal(tt.want, fake.state()) },
					200*time.Millisecond, 10*time.Millisecond, "a later sync changed the rows")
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
	want := []string{"d1 md_d0", "d2 md_d0p1", "p1 /dev/md_d0p1 on md_d0p1"}
	assert.Never(t, func() bool { return !slices.Equal(want, fake.state()) },
		200*time.Millisecond, 10*time.Millisecond, "a row was changed or deleted")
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
	want := []string{"d1 md0", "d2 sda", "p1 /dev/md0 on md0"}
	assert.Equal(t, want, fake.state())
	assert.Never(t, func() bool { return !slices.Equal(want, fake.state()) }, 200*time.Millisecond, 10*time.Millisecond)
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
	want := []string{"d1 md", "p1 /dev/md0 on md"}
	assert.Never(t, func() bool { return !slices.Equal(want, fake.state()) }, 200*time.Millisecond, 10*time.Millisecond)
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
