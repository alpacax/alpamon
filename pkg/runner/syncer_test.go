package runner

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
)

const (
	userSyncSentinelURL = "/sentinel/"
	userSyncHash        = "sha256:test"
)

type userWrite struct {
	method   string
	path     string
	syncHash string
	body     map[string]any
}

// fakeUserServer serves remote as the users sync projection and records every write.
type fakeUserServer struct {
	mu       sync.Mutex
	writes   []userWrite
	sentinel chan struct{}
}

func startUserSync(t *testing.T, remote []UserData) (*scheduler.Session, *fakeUserServer) {
	t.Helper()
	fake := &fakeUserServer{sentinel: make(chan struct{})}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/proc/users/sync/":
			_ = json.NewEncoder(w).Encode(remote)
			return
		case r.URL.Path == userSyncSentinelURL:
			close(fake.sentinel)
		case strings.HasPrefix(r.URL.Path, "/api/proc/users/"):
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			fake.mu.Lock()
			fake.writes = append(fake.writes, userWrite{method: r.Method, path: r.URL.Path, syncHash: r.Header.Get("X-Sync-Hash"), body: body})
			fake.mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	prevThreads := config.GlobalSettings.HTTPThreads
	config.GlobalSettings.HTTPThreads = 1 // one reporter delivers in queue order, so the sentinel arrives last
	t.Cleanup(func() { config.GlobalSettings.HTTPThreads = prevThreads })

	session := &scheduler.Session{BaseURL: srv.URL, Client: srv.Client()}
	rm := scheduler.StartReporters(session, agent.NewContextManager())
	t.Cleanup(func() { _ = rm.Shutdown(5 * time.Second) })
	return session, fake
}

// syncUsers runs the users sync and returns the writes it sent once the queue has drained.
func syncUsers(t *testing.T, session *scheduler.Session, fake *fakeUserServer, current []UserData) []userWrite {
	t.Helper()
	syncerMap["users"].syncData(session, current, userSyncHash)
	scheduler.Rqueue.Post(userSyncSentinelURL, nil, 80, time.Now().Add(10*time.Millisecond))
	select {
	case <-fake.sentinel:
	case <-time.After(10 * time.Second):
		t.Fatal("queued user writes were not delivered")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return append([]userWrite(nil), fake.writes...)
}

func remoteUser(id, name, shell string) UserData {
	return UserData{ID: id, Username: name, UID: 1000, GID: 1000, Directory: "/home/" + name, Shell: shell}
}

func hostUser(name, shell string, validShells []string) UserData {
	return UserData{Username: name, UID: 1000, GID: 1000, Directory: "/home/" + name, Shell: shell, ValidShells: validShells}
}

func patchedPaths(writes []userWrite) []string {
	var paths []string
	for _, w := range writes {
		if w.method == http.MethodPatch {
			paths = append(paths, w.path)
		}
	}
	return paths
}

func TestUserSyncSendsEveryUserWithTheShellListWhenNoUserChanged(t *testing.T) {
	session, fake := startUserSync(t, []UserData{
		remoteUser("1", "alice", "/bin/zsh"),
		remoteUser("2", "bob", "/bin/bash"),
	})
	shells := []string{"/bin/sh", "/bin/bash"}

	writes := syncUsers(t, session, fake, []UserData{
		hostUser("alice", "/bin/zsh", shells),
		hostUser("bob", "/bin/bash", shells),
	})

	assert.ElementsMatch(t, []string{"/api/proc/users/1/", "/api/proc/users/2/"}, patchedPaths(writes))
	for _, w := range writes {
		assert.ElementsMatch(t, []any{"/bin/sh", "/bin/bash"}, w.body["valid_shells"], w.path)
		assert.Equal(t, userSyncHash, w.syncHash, w.path)
	}
}

func TestUserSyncSendsEveryUserWithAnEmptyListWhenEtcShellsListsNoShell(t *testing.T) {
	session, fake := startUserSync(t, []UserData{
		remoteUser("1", "alice", "/bin/zsh"),
		remoteUser("2", "bob", "/bin/bash"),
	})

	writes := syncUsers(t, session, fake, []UserData{
		hostUser("alice", "/bin/zsh", []string{}),
		hostUser("bob", "/bin/bash", []string{}),
	})

	assert.ElementsMatch(t, []string{"/api/proc/users/1/", "/api/proc/users/2/"}, patchedPaths(writes))
	for _, w := range writes {
		require.Contains(t, w.body, "valid_shells", w.path)
		assert.Empty(t, w.body["valid_shells"], w.path)
		assert.Equal(t, userSyncHash, w.syncHash, w.path)
	}
}

func TestUserSyncSendsEveryUserWhenOneUserChangedAlongsideTheShellList(t *testing.T) {
	session, fake := startUserSync(t, []UserData{
		remoteUser("1", "alice", "/bin/zsh"),
		remoteUser("2", "bob", "/bin/bash"),
	})
	shells := []string{"/bin/sh", "/bin/bash", "/bin/fish"}

	writes := syncUsers(t, session, fake, []UserData{
		hostUser("alice", "/bin/zsh", shells),
		hostUser("bob", "/bin/fish", shells),
	})

	assert.ElementsMatch(t, []string{"/api/proc/users/1/", "/api/proc/users/2/"}, patchedPaths(writes))
}

func TestUserSyncSendsOnlyChangedUsersWhenTheShellListIsUnreadable(t *testing.T) {
	session, fake := startUserSync(t, []UserData{
		remoteUser("1", "alice", "/bin/zsh"),
		remoteUser("2", "bob", "/bin/bash"),
	})

	writes := syncUsers(t, session, fake, []UserData{
		hostUser("alice", "/bin/zsh", nil),
		hostUser("bob", "/bin/fish", nil),
	})

	require.Equal(t, []string{"/api/proc/users/2/"}, patchedPaths(writes))
	assert.NotContains(t, writes[0].body, "valid_shells")
	assert.Equal(t, userSyncHash, writes[0].syncHash)
}

func TestUserSyncSendsNothingWhenTheShellListIsUnreadableAndNoUserChanged(t *testing.T) {
	session, fake := startUserSync(t, []UserData{remoteUser("1", "alice", "/bin/zsh")})

	writes := syncUsers(t, session, fake, []UserData{hostUser("alice", "/bin/zsh", nil)})

	assert.Empty(t, writes)
}

func TestTimeSyncRepairsStaleOrInvalidServerData(t *testing.T) {
	const (
		current     = `{"datetime":"2026-12-11T10:01:00Z","timezone":"UTC","uptime":3660}`
		syncURL     = "/api/proc/time/-/sync/"
		rowURL      = "/api/proc/time/1/"
		sentinelURL = "/sentinel/"
	)
	for _, tt := range []struct {
		name   string
		remote string
	}{
		{"reboot", `{"id":"1","datetime":"2026-12-11T09:00:00Z","timezone":"UTC","uptime":3600}`},
		{"missing datetime", `{"id":"1","timezone":"UTC","uptime":3660}`},
		{"invalid datetime", `{"id":"1","datetime":"invalid","timezone":"UTC","uptime":3660}`},
		{"wrong datetime type", `{"id":"1","datetime":123,"timezone":"UTC","uptime":3660}`},
		{"missing uptime", `{"id":"1","datetime":"2026-12-11T09:00:00Z","timezone":"UTC"}`},
		{"null uptime", `{"id":"1","datetime":"2026-12-11T09:00:00Z","timezone":"UTC","uptime":null}`},
		{"invalid uptime", `{"id":"1","datetime":"2026-12-11T10:01:00Z","timezone":"UTC","uptime":-1}`},
		{"wrong timezone type", `{"id":"1","datetime":"2026-12-11T10:01:00Z","timezone":123,"uptime":3660}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var patches []TimeData
			remote := tt.remote
			drained := make(chan struct{}, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.Method == http.MethodGet && r.URL.Path == syncURL:
					_, err := io.WriteString(w, remote)
					assert.NoError(t, err)
				case r.Method == http.MethodPatch && r.URL.Path == rowURL:
					var submitted TimeData
					if assert.NoError(t, json.NewDecoder(r.Body).Decode(&submitted)) {
						patches = append(patches, submitted)
						submitted.ID = "1"
						body, err := json.Marshal(submitted)
						if assert.NoError(t, err) {
							remote = string(body)
						}
					}
				case r.URL.Path == sentinelURL:
					drained <- struct{}{}
				case r.URL.Path == "/api/events/events/":
					w.WriteHeader(http.StatusCreated)
				default:
					assert.Fail(t, "unexpected request", "%s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			prevThreads := config.GlobalSettings.HTTPThreads
			config.GlobalSettings.HTTPThreads = 1
			t.Cleanup(func() { config.GlobalSettings.HTTPThreads = prevThreads })
			session := &scheduler.Session{BaseURL: srv.URL, Client: srv.Client()}
			reporters := scheduler.StartReporters(session, agent.NewContextManager())
			t.Cleanup(func() { assert.NoError(t, reporters.Shutdown(5*time.Second)) })

			var sample TimeData
			require.NoError(t, json.Unmarshal([]byte(current), &sample))
			timeSyncer := syncerMap["time"]
			for range 2 {
				timeSyncer.syncData(session, sample, timeSyncer.ComputeHash(sample))
				scheduler.Rqueue.Post(sentinelURL, nil, 80, time.Now().Add(10*time.Millisecond))
				select {
				case <-drained:
				case <-time.After(10 * time.Second):
					t.Fatal("queued time writes were not delivered")
				}
				mu.Lock()
				writes := append([]TimeData(nil), patches...)
				mu.Unlock()
				require.Equal(t, []TimeData{sample}, writes, "expected one PATCH across successive time syncs")
			}
		})
	}
}

func TestStartupTimeSync(t *testing.T) {
	const (
		syncURL  = "/api/proc/time/-/sync/"
		rowURL   = "/api/proc/time/1/"
		listURL  = "/api/proc/time/"
		row      = `{"id":"1","datetime":"2026-12-11T10:01:00Z","timezone":"UTC","uptime":3750}`
		exact    = `{"id":"1","datetime":"2026-12-11T10:01:00+00:00","timezone":"UTC","uptime":3660}`
		sameBoot = `{"id":"1","datetime":"2026-12-11T10:00:00Z","timezone":"UTC","uptime":3600}`
	)
	type requestCounts struct{ gets, patches, posts int }
	for _, tt := range []struct {
		name       string
		remote     string
		failMethod string
		want       []requestCounts
	}{
		{"reboot within 120 seconds", row, "", []requestCounts{{gets: 1, patches: 1}, {gets: 1, patches: 1}}},
		{"same boot with an older sample", sameBoot, "", []requestCounts{{gets: 1, patches: 1}, {gets: 1, patches: 1}}},
		{"identical sample", exact, "", []requestCounts{{gets: 1}, {gets: 1}}},
		{"missing row", "", "", []requestCounts{{gets: 1, posts: 1}, {gets: 1, posts: 1}}},
		{"failed GET retries", row, http.MethodGet, []requestCounts{{gets: 1}, {gets: 2, patches: 1}, {gets: 2, patches: 1}}},
		{"failed PATCH retries", row, http.MethodPatch, []requestCounts{{gets: 1, patches: 1}, {gets: 2, patches: 2}, {gets: 2, patches: 2}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sample := TimeData{Datetime: "2026-12-11T10:01:00Z", Timezone: "UTC", Uptime: 3660}
			startupTime.done.Store(false)
			t.Cleanup(func() { startupTime.done.Store(false) })
			previousCollect := timeRowSyncer.collect
			timeRowSyncer.collect = func() (TimeData, error) { return sample, nil }
			t.Cleanup(func() { timeRowSyncer.collect = previousCollect })

			var mu sync.Mutex
			var counts requestCounts
			remote, failMethod := tt.remote, tt.failMethod
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.Method == http.MethodPost && r.URL.Path == syncCheckURL:
					_, err := io.WriteString(w, `{"sync_required":[]}`)
					assert.NoError(t, err)
				case r.Method == http.MethodGet && r.URL.Path == syncURL:
					counts.gets++
					if assert.True(t, syncMutex.TryLock(), "startup GET holds the shared sync mutex") {
						syncMutex.Unlock()
					}
					if failMethod == http.MethodGet {
						failMethod = ""
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					if remote == "" {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					_, err := io.WriteString(w, remote)
					assert.NoError(t, err)
				case r.Method == http.MethodPatch && r.URL.Path == rowURL:
					counts.patches++
					assert.Equal(t, timeRowSyncer.ComputeHash(sample), r.Header.Get("X-Sync-Hash"))
					var submitted TimeData
					assert.NoError(t, json.NewDecoder(r.Body).Decode(&submitted))
					assert.Equal(t, sample, submitted)
					if failMethod == http.MethodPatch {
						failMethod = ""
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					remote = exact
				case r.Method == http.MethodPost && r.URL.Path == listURL:
					counts.posts++
					assert.Equal(t, timeRowSyncer.ComputeHash(sample), r.Header.Get("X-Sync-Hash"))
					remote = exact
					w.WriteHeader(http.StatusCreated)
				case r.URL.Path == "/api/servers/servers/-/sync/" || r.URL.Path == "/api/events/events/":
					w.WriteHeader(http.StatusOK)
				default:
					assert.Fail(t, "unexpected request", "%s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			previousThreads, previousQueue := config.GlobalSettings.HTTPThreads, scheduler.Rqueue
			config.GlobalSettings.HTTPThreads = 1
			t.Cleanup(func() {
				config.GlobalSettings.HTTPThreads, scheduler.Rqueue = previousThreads, previousQueue
			})
			session := &scheduler.Session{BaseURL: srv.URL, Client: srv.Client()}
			reporters := scheduler.StartReporters(session, agent.NewContextManager())
			t.Cleanup(func() { assert.NoError(t, reporters.Shutdown(5*time.Second)) })

			for attempt, want := range tt.want {
				SyncSystemInfo(session, []string{"time"})
				mu.Lock()
				got := counts
				mu.Unlock()
				assert.Equal(t, want, got, "request counts after sync %d", attempt+1)
			}
		})
	}
}

func TestStartupTimeSyncSkipsUsersAndGroupsSync(t *testing.T) {
	startupTime.done.Store(false)
	t.Cleanup(func() { startupTime.done.Store(false) })
	previousCollect := timeRowSyncer.collect
	timeRowSyncer.collect = func() (TimeData, error) {
		return TimeData{Datetime: "2026-12-11T10:01:00Z", Timezone: "UTC", Uptime: 3660}, nil
	}
	t.Cleanup(func() { timeRowSyncer.collect = previousCollect })

	timeRequested := make(chan struct{})
	releaseTime := make(chan struct{})
	unblockTime := sync.OnceFunc(func() { close(releaseTime) })
	var timeGets, timePatches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/proc/time/-/sync/":
			if timeGets.Add(1) == 1 {
				close(timeRequested)
			}
			select {
			case <-releaseTime:
			case <-r.Context().Done():
				return
			}
			_, err := io.WriteString(w, `{"id":"1","datetime":"2026-12-11T10:01:00Z","timezone":"UTC","uptime":3750}`)
			assert.NoError(t, err)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/proc/time/1/":
			timePatches.Add(1)
		case r.Method == http.MethodPost && r.URL.Path == syncCheckURL:
			_, err := io.WriteString(w, `{"sync_required":[]}`)
			assert.NoError(t, err)
		case r.URL.Path == accessPolicyURL:
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/api/servers/servers/-/sync/" || r.URL.Path == "/api/events/events/":
			w.WriteHeader(http.StatusOK)
		default:
			assert.Fail(t, "unexpected request", "%s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	previousThreads, previousQueue := config.GlobalSettings.HTTPThreads, scheduler.Rqueue
	config.GlobalSettings.HTTPThreads = 1
	t.Cleanup(func() {
		config.GlobalSettings.HTTPThreads, scheduler.Rqueue = previousThreads, previousQueue
	})
	session := &scheduler.Session{BaseURL: srv.URL, Client: srv.Client()}
	reporters := scheduler.StartReporters(session, agent.NewContextManager())
	t.Cleanup(func() { assert.NoError(t, reporters.Shutdown(5*time.Second)) })

	priorityDone := make(chan struct{})
	safego.Go("test priority inventory sync", func() {
		defer close(priorityDone)
		SyncSystemInfo(session, []string{"groups", "users"})
	}, nil)
	defer func() {
		unblockTime()
		<-priorityDone
	}()
	select {
	case <-priorityDone:
	case <-timeRequested:
		t.Fatal("groups and users sync requested the stalled time endpoint")
	case <-time.After(5 * time.Second):
		t.Fatal("groups and users sync did not finish")
	}
	require.Zero(t, timeGets.Load())
	require.False(t, startupTime.done.Load())

	unblockTime()
	SyncSystemInfo(session, nil)
	assert.EqualValues(t, 1, timeGets.Load())
	assert.EqualValues(t, 1, timePatches.Load())
	assert.True(t, startupTime.done.Load())
}
