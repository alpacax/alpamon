package runner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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

func startDiskSync(t *testing.T, fake *fakeDiskServer, disks []Disk, partitions []Partition) *scheduler.Session {
	t.Helper()
	fake.hashes = map[string]string{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	diskSyncer := syncerMap["disks"].(*multiRowSyncer[Disk])
	partitionSyncer := syncerMap["partitions"].(*multiRowSyncer[Partition])
	collectDisks, collectPartitions := diskSyncer.collect, partitionSyncer.collect
	threads := config.GlobalSettings.HTTPThreads
	t.Cleanup(func() {
		diskSyncer.collect, partitionSyncer.collect = collectDisks, collectPartitions
		config.GlobalSettings.HTTPThreads = threads
	})
	diskSyncer.collect = func() ([]Disk, error) { return disks, nil }
	partitionSyncer.collect = func() ([]Partition, error) { return partitions, nil }
	config.GlobalSettings.HTTPThreads = 4 // the default, so queued writes can overtake each other

	session := &scheduler.Session{BaseURL: srv.URL, Client: srv.Client()}
	rm := scheduler.StartReporters(session, agent.NewContextManager())
	t.Cleanup(func() { _ = rm.Shutdown(5 * time.Second) })
	return session
}

func diskRow(id, name string) Disk { return Disk{ID: id, Name: name} }

func partitionRow(id, device, diskName string) Partition {
	return Partition{ID: id, Name: device, DiskName: diskName, Fstype: "ext4", MountPoints: []string{"/mnt/" + device}}
}

func storedOn(id, device, diskID string) storedPartition {
	return storedPartition{partitionRow(id, device, ""), diskID}
}

func TestSyncMovesLegacyRAIDNames(t *testing.T) {
	keys := []string{"disks", "partitions"}
	tests := []struct {
		name       string
		remote     []Disk
		remoteOn   []storedPartition
		disks      []Disk
		partitions []Partition
		want       []string
	}{
		{
			name:   "two arrays, one partitioned",
			remote: []Disk{diskRow("d1", "md"), diskRow("d2", "md0p1"), diskRow("d3", "sda")},
			remoteOn: []storedPartition{
				storedOn("p1", "/dev/md0p1", "d1"), storedOn("p2", "/dev/md1", "d1"), storedOn("p3", "/dev/sda1", "d3"),
			},
			disks: []Disk{diskRow("", "md0"), diskRow("", "md1"), diskRow("", "sda")},
			partitions: []Partition{
				partitionRow("", "/dev/md0p1", "md0"), partitionRow("", "/dev/md1", "md1"), partitionRow("", "/dev/sda1", "sda"),
			},
			want: []string{
				"d1 md0", "d3 sda", "new-1 md1",
				"p1 /dev/md0p1 on md0", "p2 /dev/md1 on md1", "p3 /dev/sda1 on sda",
			},
		},
		{
			name:       "the lowest number, not the first by text",
			remote:     []Disk{diskRow("d1", "md")},
			remoteOn:   []storedPartition{storedOn("p1", "/dev/md2", "d1"), storedOn("p2", "/dev/md10", "d1")},
			disks:      []Disk{diskRow("", "md10"), diskRow("", "md2")},
			partitions: []Partition{partitionRow("", "/dev/md10", "md10"), partitionRow("", "/dev/md2", "md2")},
			want:       []string{"d1 md2", "new-1 md10", "p1 /dev/md2 on md2", "p2 /dev/md10 on md10"},
		},
		{
			name:       "a partition linked to a partition's own disk row",
			remote:     []Disk{diskRow("d1", "md_d0"), diskRow("d2", "md_d0p1")},
			remoteOn:   []storedPartition{storedOn("p1", "/dev/md_d0p1", "d2")},
			disks:      []Disk{diskRow("", "md_d0")},
			partitions: []Partition{partitionRow("", "/dev/md_d0p1", "md_d0")},
			want:       []string{"d1 md_d0", "p1 /dev/md_d0p1 on md_d0"},
		},
		{
			name:       "the new name is already stored",
			remote:     []Disk{diskRow("d1", "md"), diskRow("d2", "md0")},
			remoteOn:   []storedPartition{storedOn("p1", "/dev/md0", "d1")},
			disks:      []Disk{diskRow("", "md0")},
			partitions: []Partition{partitionRow("", "/dev/md0", "md0")},
			want:       []string{"d2 md0", "p1 /dev/md0 on md0"},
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
				session := startDiskSync(t, fake, tt.disks, tt.partitions)

				require.Eventually(t, func() bool {
					SyncSystemInfo(session, keys)
					return slices.Equal(tt.want, fake.state())
				}, 5*time.Second, 100*time.Millisecond, "want %v", tt.want)

				fake.mu.Lock()
				fake.hashes = map[string]string{} // the server asks for every category again
				fake.mu.Unlock()
				SyncSystemInfo(session, keys)
				assert.Never(t, func() bool { return !slices.Equal(tt.want, fake.state()) },
					60*time.Millisecond, 10*time.Millisecond, "a later sync changed the rows")
			})
		}
	}
}
