package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

// Syncer encapsulates per-category sync logic.
type Syncer interface {
	Key() string
	Collect() (any, error)
	Def() commitDef
	ComputeHash(data any) string
}

// syncable extends Syncer with sync execution using pre-collected data.
type syncable interface {
	Syncer
	// syncData syncs using pre-collected data from Collect().
	// The hash protocol collects data once in Step 1 for hashing
	// and reuses it here in Step 3 for syncing.
	// The hash is sent as X-Sync-Hash header on write requests
	// so the server can store it for future sync-check comparisons.
	syncData(session *scheduler.Session, data any, hash string)
}

var timeRowSyncer = &singleRowSyncer[TimeData]{
	key:          "time",
	collect:      getTimeData,
	decodeRemote: decodeTimeData,
	hashTransform: func(td TimeData) any {
		return TimeData{Timezone: td.Timezone}
	},
}

// syncers registers all 9 syncable data categories.
// server and firewall are handled separately.
//
// Order matters: parent categories must precede their children to satisfy
// server-side FK constraints during sync POST operations:
//   - groups → users    (SystemUser.group FK)
//   - interfaces → addresses (InterfaceAddress.interface FK, hard fail)
//   - disks → partitions    (Partition.disk FK)
var syncers = []syncable{
	&singleRowSyncer[SystemData]{key: "info", collect: getSystemData},
	&singleRowSyncer[OSData]{key: "os", collect: getOsData},
	timeRowSyncer,
	&multiRowSyncer[GroupData]{key: "groups", collect: getGroupData},
	&multiRowSyncer[UserData]{
		key:     "users",
		collect: getUserData,
		rewriteAll: func(us []UserData) bool {
			return len(us) > 0 && us[0].ValidShells != nil
		},
	},
	&multiRowSyncer[Interface]{key: "interfaces", collect: getNetworkInterfaces},
	&multiRowSyncer[Address]{key: "addresses", collect: getNetworkAddresses},
	&multiRowSyncer[Disk]{key: "disks", collect: getDisks},
	&multiRowSyncer[Partition]{key: "partitions", collect: getPartitions},
}

// singleRowSyncer handles categories with a single data row (info, os, time).
type singleRowSyncer[T ComparableData] struct {
	key           string
	collect       func() (T, error)
	decodeRemote  func([]byte) (T, error)
	hashTransform func(T) any
}

func (s *singleRowSyncer[T]) Key() string { return s.key }

func (s *singleRowSyncer[T]) Collect() (any, error) { return s.collect() }

func (s *singleRowSyncer[T]) Def() commitDef { return commitDefs[s.key] }

func (s *singleRowSyncer[T]) ComputeHash(data any) string {
	typed, ok := data.(T)
	if !ok {
		log.Debug().Str("key", s.key).Msg("Unexpected data type in ComputeHash, forcing sync.")
		return ""
	}
	if s.hashTransform != nil {
		return computeFingerprint(s.hashTransform(typed))
	}
	return computeFingerprint(typed)
}

func (s *singleRowSyncer[T]) syncData(session *scheduler.Session, data any, hash string) {
	current, ok := data.(T)
	if !ok {
		log.Error().Msgf("Invalid data type for %s, skipping sync.", s.key)
		return
	}
	entry := s.Def()
	resp, statusCode, err := session.Get(utils.JoinPath(entry.URL, entry.URLSuffix), scheduler.DefaultRequestTimeout)
	if err != nil {
		log.Error().Err(err).Msgf("Failed to get data for %s.", s.key)
		return
	}
	switch statusCode {
	case http.StatusOK:
		var remote T
		if s.decodeRemote != nil {
			remote, err = s.decodeRemote(resp)
		} else {
			err = json.Unmarshal(resp, &remote)
		}
		if err != nil {
			log.Error().Err(err).Msgf("Failed to unmarshal remote data for %s.", s.key)
			return
		}
		compareData(entry, current, remote, hash)
	case http.StatusNotFound:
		compareData(entry, current, nil, hash)
	default:
		log.Error().Msgf("Unexpected HTTP %d when syncing %s.", statusCode, s.key)
	}
}

type startupTimeSync struct {
	mu   sync.Mutex
	done atomic.Bool
}

// syncIfPending reports whether the startup attempt owns time for this sync.
func (s *startupTimeSync) syncIfPending(session *scheduler.Session) bool {
	if s.done.Load() {
		return false
	}
	if !s.mu.TryLock() {
		// Another sync can proceed with the rest of its inventory while startup sends time.
		return !s.done.Load()
	}
	defer s.mu.Unlock()
	if s.done.Load() {
		return false
	}

	current, err := timeRowSyncer.collect()
	if err != nil {
		log.Warn().Err(err).Msg("Failed to collect startup time sample.")
		return true
	}
	if sendStartupTime(session, current) {
		s.done.Store(true)
	}
	return true
}

func sendStartupTime(session *scheduler.Session, current TimeData) bool {
	entry := timeRowSyncer.Def()
	resp, status, err := session.Get(utils.JoinPath(entry.URL, entry.URLSuffix), scheduler.DefaultRequestTimeout)
	if err != nil {
		log.Warn().Err(err).Msg("Failed to read time at startup.")
		return false
	}

	method, url := http.MethodPost, entry.URL
	switch status {
	case http.StatusOK:
		remote, err := decodeTimeData(resp)
		if err != nil {
			log.Warn().Err(err).Msg("Failed to decode time at startup.")
			return false
		}
		if current.sameSample(remote) {
			return true
		}
		method, url = http.MethodPatch, entry.URL+remote.ID+"/"
	case http.StatusNotFound:
		// Create the first time row.
	default:
		log.Warn().Int("status", status).Msg("Unexpected response when reading time at startup.")
		return false
	}

	headers := syncHashHeader(timeRowSyncer.ComputeHash(current))
	_, status, _, err = session.RequestWithHeaders(method, url, current.GetData(), scheduler.DefaultRequestTimeout, headers)
	if err != nil || status < 200 || status >= 300 {
		log.Warn().Err(err).Int("status", status).Msg("Failed to write time at startup.")
		return false
	}
	return true
}

func decodeTimeData(data []byte) (TimeData, error) {
	var row struct {
		ID       string          `json:"id"`
		Timezone json.RawMessage `json:"timezone"`
		Datetime json.RawMessage `json:"datetime"`
		Uptime   json.RawMessage `json:"uptime"`
	}
	if err := json.Unmarshal(data, &row); err != nil {
		return TimeData{}, err
	}
	if row.ID == "" {
		return TimeData{}, errors.New("time row is missing its ID")
	}
	remote := TimeData{ID: row.ID}
	var datetime string
	var uptime *uint64
	var timezone *string
	// Keep the row ID when a time field is unusable so a PATCH can repair the row.
	if json.Unmarshal(row.Datetime, &datetime) == nil &&
		json.Unmarshal(row.Uptime, &uptime) == nil && uptime != nil &&
		json.Unmarshal(row.Timezone, &timezone) == nil && timezone != nil {
		remote.Datetime = datetime
		remote.Uptime = *uptime
		remote.Timezone = *timezone
	}
	return remote, nil
}

// multiRowSyncer handles categories with multiple data rows (users, groups, etc.).
type multiRowSyncer[T ComparableData] struct {
	key        string
	collect    func() ([]T, error)
	rewriteAll func([]T) bool
}

func (s *multiRowSyncer[T]) Key() string { return s.key }

func (s *multiRowSyncer[T]) Collect() (any, error) { return s.collect() }

func (s *multiRowSyncer[T]) Def() commitDef { return commitDefs[s.key] }

func (s *multiRowSyncer[T]) ComputeHash(data any) string {
	return computeFingerprint(data)
}

func (s *multiRowSyncer[T]) syncData(session *scheduler.Session, data any, hash string) {
	current, ok := data.([]T)
	if !ok {
		log.Error().Msgf("Invalid data type for %s, skipping sync.", s.key)
		return
	}
	rewriteAll := s.rewriteAll != nil && s.rewriteAll(current)
	entry := s.Def()
	resp, statusCode, err := session.Get(utils.JoinPath(entry.URL, entry.URLSuffix), scheduler.DefaultRequestTimeout)
	if err != nil {
		log.Error().Err(err).Msgf("Failed to get data for %s.", s.key)
		return
	}
	switch statusCode {
	case http.StatusOK:
		var remote []T
		if err := json.Unmarshal(resp, &remote); err != nil {
			log.Error().Err(err).Msgf("Failed to unmarshal remote data for %s.", s.key)
			return
		}
		compareListData(entry, current, remote, hash, rewriteAll)
	case http.StatusNotFound:
		compareListData(entry, current, nil, hash, rewriteAll)
	default:
		log.Error().Msgf("Unexpected HTTP %d when syncing %s.", statusCode, s.key)
	}
}

// syncSnapshot holds the result of Step 1: per-category collected data and their hashes.
type syncSnapshot struct {
	hashes SyncHashes
	data   map[string]any
}

// collectionOrder returns syncers with disks last, so that they are read after the
// partitions that name them. Rows are still sent in the order of syncers.
func collectionOrder() []syncable {
	order := slices.DeleteFunc(slices.Clone(syncers), func(s syncable) bool { return s.Key() == "disks" })
	return append(order, syncerMap["disks"])
}

// collectSnapshot collects data and computes hashes for the given syncers.
// If keys is empty, all syncers are collected (full sync).
func collectSnapshot(keys []string) syncSnapshot {
	fullSync := len(keys) == 0
	snap := syncSnapshot{
		hashes: make(SyncHashes, len(syncers)),
		data:   make(map[string]any, len(syncers)),
	}
	for _, s := range collectionOrder() {
		if !fullSync && !slices.Contains(keys, s.Key()) {
			continue
		}
		d, err := s.Collect()
		if err != nil {
			log.Debug().Err(err).Msgf("Failed to collect %s data.", s.Key())
			continue
		}
		snap.data[s.Key()] = d
		snap.hashes[s.Key()] = s.ComputeHash(d)
	}
	return snap
}

func (s syncSnapshot) empty() bool { return len(s.hashes) == 0 }

// syncerMap is a lookup map from key to syncable, built from syncers.
var syncerMap = func() map[string]syncable {
	m := make(map[string]syncable, len(syncers))
	for _, s := range syncers {
		key := s.Key()
		if _, exists := m[key]; exists {
			log.Fatal().Str("key", key).Msg("duplicate syncer key registered")
		}
		m[key] = s
	}
	return m
}()

// syncHashHeader returns headers with X-Sync-Hash, or nil if hash is empty.
func syncHashHeader(hash string) scheduler.Headers {
	if hash == "" {
		return nil
	}
	return scheduler.Headers{"X-Sync-Hash": hash}
}

// computeFingerprint returns a SHA-256 hash of the JSON-serialized data.
// Returns an empty string on serialization error, causing the server to always flag the category for sync.
func computeFingerprint(data any) string {
	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return ""
	}
	hash := sha256.Sum256(jsonBytes)
	return "sha256:" + hex.EncodeToString(hash[:])
}

// assignToCommitData maps a syncer's collected data to the appropriate commitData field.
func assignToCommitData(data *commitData, key string, result any) {
	switch key {
	case "info":
		data.Info = result.(SystemData)
	case "os":
		data.OS = result.(OSData)
	case "time":
		t := result.(TimeData)
		data.Time = &t
	case "users":
		data.Users = result.([]UserData)
	case "groups":
		data.Groups = result.([]GroupData)
	case "interfaces":
		data.Interfaces = result.([]Interface)
	case "addresses":
		data.Addresses = result.([]Address)
	case "disks":
		data.Disks = result.([]Disk)
	case "partitions":
		data.Partitions = result.([]Partition)
	default:
		log.Error().Str("key", key).Msg("unknown sync key in assignToCommitData")
	}
}
