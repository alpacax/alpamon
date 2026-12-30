package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/exposure"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/alpacax/alpamon/v2/pkg/version"
	"github.com/google/go-cmp/cmp"
	"github.com/rs/zerolog/log"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
)

const (
	commitURL       = "/api/servers/servers/-/commit/"
	eventURL        = "/api/events/events/"
	accessPolicyURL = "/api/servers/servers/-/access-policy/"
	syncCheckURL    = "/api/servers/servers/-/sync-check/"

	// maxDeferredSyncJitterSeconds is the upper bound (exclusive) for the
	// fallback deferred sync delay. The primary path is the server-initiated
	// sync command (arrives ~15-45s after commit). This fallback covers the
	// case where the server command doesn't arrive. The 30-60s window gives
	// the server command time to arrive first, while limiting the gap during
	// which the collector may reference entities the server doesn't know yet.
	maxDeferredSyncJitterSeconds = 61

	// minDeferredSyncJitterSeconds is the minimum delay before the fallback
	// deferred sync. This 30s lower bound is a tradeoff: it often gives
	// Rqueue processing, the HTTP round trip, server commit handling, and
	// server-side sync scheduling time to complete first, but is not a
	// guarantee for the full ~15-45s scheduling range in every case.
	minDeferredSyncJitterSeconds = 30

	// maxPrioritySyncJitterSeconds is the upper bound (exclusive) for the
	// jitter before priority sync (groups/users). This distributes IAM
	// matching load when N servers are IaC-provisioned simultaneously,
	// while keeping WebSH/WebFTP available within a few seconds.
	maxPrioritySyncJitterSeconds = 6

	IFF_UP          = 1 << 0 // Interface is up
	IFF_LOOPBACK    = 1 << 3 // Loopback interface
	IFF_POINTOPOINT = 1 << 4 // Point-to-point link
	IFF_RUNNING     = 1 << 6 // Interface is running
)

var syncMutex sync.Mutex
var startupTime startupTimeSync

// essentialSyncKeys are categories included in the lightweight commit.
// These provide enough data for the server to set commissioned=True
// and enable Websh/WebFTP platform detection.
var essentialSyncKeys = map[string]bool{"info": true, "os": true}

// prioritySyncKeys are categories synced immediately after the lightweight
// commit to enable Websh/WebFTP as quickly as possible. WebSH session
// creation requires SystemUser records (login_enabled check), which only
// exist after users/groups are synced. groups must precede users (FK).
var prioritySyncKeys = []string{"groups", "users"}

// deferredSyncKeys are the remaining categories synced via the server-
// initiated sync command or fallback timer. These involve heavier server-
// side processing and are not needed for immediate Websh/WebFTP access.
//
// Order reflects FK dependencies: parents before children
// (interfaces→addresses, disks→partitions).
var deferredSyncKeys = []string{
	"time",
	"interfaces", "addresses",
	"disks", "partitions",
}

var listPartitions = disk.Partitions // swapped by tests for a fixture list

// CommitAsync commits system information asynchronously
// Uses ContextManager for coordinated lifecycle management
func CommitAsync(session *scheduler.Session, commissioned bool, ctxManager *agent.ContextManager) {
	// The startup probe is diagnostic only. Each report uses its own probe to set the capability.
	safego.Go("startup files host probe", func() {
		filesHostReachable(ctxManager.Root(), session.BaseURL)
	}, nil)

	if commissioned {
		// Use a goroutine with delayed execution for commissioned systems
		safego.Go("delayed system sync", func() {
			// Get application-level context for shutdown coordination
			ctx := ctxManager.Root()

			// Wait for either timeout or shutdown signal
			select {
			case <-time.After(5 * time.Second):
				// Timeout occurred, proceed with sync
				SyncSystemInfo(session, nil)
			case <-ctx.Done():
				// Shutdown occurred before timeout, skip sync
				log.Debug().Msg("Skipping syncSystemInfo due to shutdown")
			}
		}, nil)
	} else {
		committed := false // read only by onPanic, which runs on this goroutine
		safego.Go("initial system commit", func() {
			ctx := ctxManager.Root()

			// Step 1: Immediate lightweight commit (no delay).
			// Sends only essential data (os, info, server) so the server
			// sets commissioned=True and the server appears as "connected".
			select {
			case <-ctx.Done():
				log.Debug().Msg("Skipping lightweight commit due to shutdown")
				return
			default:
			}
			log.Info().Msg("Committing essential system information (lightweight).")
			syncAccessPolicy(session)
			if essentialData := collectEssentialData(); essentialData != nil {
				commitAndNotify(essentialData)
				committed = true
				log.Info().Msg("Essential system information committed.")
			} else {
				// Essential collection failed; fall back to full commit.
				CommitSystemInfo()
				return
			}

			// Step 2: Sync users/groups after short jitter (0-5s) so Websh/
			// WebFTP become available quickly. The jitter distributes IAM
			// matching load when many IaC-provisioned servers start at once.
			priorityJitter := time.Duration(rand.IntN(maxPrioritySyncJitterSeconds)) * time.Second
			select {
			case <-time.After(priorityJitter):
				SyncSystemInfo(session, prioritySyncKeys)
				exposure.Trigger()
			case <-ctx.Done():
				log.Debug().Msg("Skipping priority sync due to shutdown")
				return
			}

			// Step 3: Fallback deferred sync after 30-60s.
			// The server schedules a sync command after processing the commit
			// (~15-45s). This fallback runs unconditionally but is harmless if
			// the server command already triggered sync — the hash protocol
			// makes duplicate syncs a no-op.
			jitter := time.Duration(
				rand.IntN(maxDeferredSyncJitterSeconds-minDeferredSyncJitterSeconds)+minDeferredSyncJitterSeconds,
			) * time.Second
			timer := time.NewTimer(jitter)
			defer timer.Stop()
			select {
			case <-timer.C:
				SyncSystemInfo(session, deferredSyncKeys)
			case <-ctx.Done():
				log.Debug().Msg("Skipping deferred sync due to shutdown")
			}
		}, func() { retryInitialCommit(ctxManager.Root(), committed, CommitSystemInfo) })
	}
}

// retryInitialCommit reruns the commit only this goroutine sends, unless it landed or shutdown began.
// The rerun hits the same collectors, so only a transient panic recovers here.
func retryInitialCommit(ctx context.Context, committed bool, commit func()) {
	if committed || ctx.Err() != nil {
		return
	}
	commit()
}

func CommitSystemInfo() {
	log.Debug().Msg("Start committing system information.")

	data := collectData()
	commitAndNotify(data)

	// Sync firewall rules after committing system info
	// Skip if firewall functionality is disabled
	// Note: Full firewall sync is handled by FirewallHandler in executor package
	if utils.IsFirewallDisabled() {
		log.Debug().Msg("Skipping firewall sync - firewall functionality is disabled")
	} else {
		log.Debug().Msg("Firewall sync delegated to executor FirewallHandler")
	}

	log.Info().Msg("Completed committing system information.")
}

// commitAndNotify sends commit data to the server and posts a commit event.
func commitAndNotify(data *commitData) {
	scheduler.Rqueue.Put(commitURL, scheduler.ReportBody(func(ctx context.Context, serverURL string) any {
		body := *data
		body.Capabilities = reportCapabilities(ctx, serverURL, agentCapabilities())
		return &body
	}), 80, time.Time{})
	scheduler.Rqueue.Post(eventURL, fmt.Appendf(nil, `{
		"reporter": "alpamon",
		"record": "committed",
		"description": "Committed system information. version: %s"}`, version.Version), 80, time.Time{})
}

// A concurrent PATCH may have sent an older capability list.
func (*commitData) WithReportSend(send func()) {
	serverPublisher.commission(send)
}

// collectEssentialData collects only the essential categories (info, os)
// plus server-level fields (version, pam_version, load). The resulting
// commitData omits deferred fields via omitempty tags.
// Returns nil if any essential category fails to collect, signaling the
// caller to fall back to the full commit path.
func collectEssentialData() *commitData {
	data := &commitData{
		Version:      version.Version,
		PamVersion:   utils.GetPamVersion(),
		SshdUsePam:   utils.GetSSHDUsePAM(),
		LoginCapture: utils.GetLoginCapture(),
		Capabilities: agentCapabilities(),
	}

	if load, err := getLoadAverage(); err == nil {
		data.Load = load
	} else {
		log.Debug().Err(err).Msg("Failed to retrieve load average.")
	}

	for _, s := range syncers {
		if !essentialSyncKeys[s.Key()] {
			continue
		}
		result, err := s.Collect()
		if err != nil {
			log.Warn().Err(err).Msgf("Failed to collect essential %s data, falling back to full commit.", s.Key())
			return nil
		}
		assignToCommitData(data, s.Key(), result)
		if h := s.ComputeHash(result); h != "" {
			if data.SyncHashes == nil {
				data.SyncHashes = make(SyncHashes)
			}
			data.SyncHashes[s.Key()] = h
		}
	}

	return data
}

func SyncSystemInfo(session *scheduler.Session, keys []string) {
	keys, exposureOnly := takeExposureKey(keys)
	if exposureOnly {
		return
	}

	log.Debug().Msg("Start system information synchronization.")

	fullSync := len(keys) == 0
	skipTime := (fullSync || slices.Contains(keys, "time")) && startupTime.syncIfPending(session)

	syncMutex.Lock()
	defer syncMutex.Unlock()

	// Warn about unknown keys from caller (e.g., info sync command).
	if !fullSync {
		for _, key := range keys {
			if key != "server" && key != "firewall" {
				if _, ok := syncerMap[key]; !ok {
					log.Warn().Str("key", key).Msg("Unknown sync key requested, ignoring.")
				}
			}
		}
	}

	// server is always synced unconditionally (not hashed).
	syncServerData(session)

	// Step 1: collect data and compute hashes for data categories.
	snap := collectSnapshot(keys)

	// Step 2 & 3: check hashes with server and sync changed categories.
	if !snap.empty() {
		for _, key := range syncRAIDDisks(session, snap, syncRequiredKeys(session, snap)) {
			if key == "time" && skipTime {
				continue
			}
			data, exists := snap.data[key]
			if !exists {
				log.Warn().Str("key", key).Msg("Server requested sync for uncollected category, skipping.")
				continue
			}
			s, ok := syncerMap[key]
			if !ok {
				log.Warn().Str("key", key).Msg("Server returned unknown sync category, skipping.")
				continue
			}
			s.syncData(session, data, snap.hashes[key])
		}
	}

	// firewall is always synced separately (not hashed).
	if fullSync || slices.Contains(keys, "firewall") {
		syncFirewallData()
	}

	if fullSync {
		syncAccessPolicy(session)
	}

	log.Info().Msg("Completed system information synchronization.")
}

// exposureSyncKey asks for an exposure read. It is not a sync-check
// category: the exposure report has its own endpoints.
const exposureSyncKey = "exposure"

var triggerExposure = exposure.Trigger

// takeExposureKey triggers an exposure read when keys name it and returns
// the remaining keys. exposureOnly is set when nothing else was asked for,
// so a sync of just "exposure" never turns into a full sync. On a platform
// that does not report exposure the key is left in place and ignored as an
// unknown key, as before.
func takeExposureKey(keys []string) (rest []string, exposureOnly bool) {
	if !exposure.Supported || !slices.Contains(keys, exposureSyncKey) {
		return keys, false
	}
	triggerExposure()
	rest = slices.DeleteFunc(slices.Clone(keys), func(k string) bool { return k == exposureSyncKey })
	return rest, len(rest) == 0
}

type capabilityPublisher struct {
	mu         sync.Mutex
	last       []string
	sending    bool
	dirty      bool
	generation uint64
}

func (p *capabilityPublisher) commission(send func()) {
	send()
	p.mu.Lock()
	p.generation++
	p.last = nil
	p.mu.Unlock()
	notifyCapabilityRefresh()
}

func (p *capabilityPublisher) publish(force bool, capabilities func() []string, send func([]string) bool) {
	p.mu.Lock()
	if p.sending {
		p.dirty = true
		p.mu.Unlock()
		return
	}
	p.sending = true
	generation := p.generation
	last := p.last
	p.mu.Unlock()

	current := capabilities()
	skip := !force && last != nil && slices.Equal(current, last)
	ok := skip || send(current)

	p.mu.Lock()
	if ok && p.generation == generation && !p.dirty {
		p.last = slices.Clone(current)
	} else {
		p.last = nil
	}
	refresh := p.dirty || p.generation != generation
	p.dirty = false
	p.sending = false
	p.mu.Unlock()
	if refresh {
		notifyCapabilityRefresh()
	}
}

var serverPublisher capabilityPublisher

func syncServerData(session *scheduler.Session) {
	publishServerData(context.Background(), session, true)
}

func publishServerData(ctx context.Context, session *scheduler.Session, force bool) {
	if session == nil || session.Client == nil {
		return
	}
	serverPublisher.publish(force, agentCapabilities, func(capabilities []string) bool {
		loadAvg, err := getLoadAverage()
		if err != nil {
			log.Debug().Err(err).Msg("Failed to retrieve load average.")
		}
		capabilities = reportCapabilities(ctx, session.BaseURL, capabilities)
		if ctx.Err() != nil {
			return false
		}
		data := serverDataWithCapabilities(loadAvg, capabilities)
		entry := commitDefs["server"]
		_, status, err := session.Patch(utils.JoinPath(entry.URL, entry.URLSuffix), data, 10*time.Second)
		if err != nil || status < 200 || status >= 300 {
			log.Warn().Err(err).Int("status", status).Msg("Server data report failed.")
			return false
		}
		return true
	})
}

func serverDataWithCapabilities(load float64, capabilities []string) *ServerData {
	return &ServerData{
		Version:      version.Version,
		PamVersion:   utils.GetPamVersion(),
		SshdUsePam:   utils.GetSSHDUsePAM(),
		LoginCapture: utils.GetLoginCapture(),
		Load:         load,
		Capabilities: capabilities,
	}
}

func syncFirewallData() {
	if utils.IsFirewallDisabled() {
		log.Debug().Msg("Skipping firewall sync - firewall functionality is disabled")
		return
	}
	log.Debug().Msg("Firewall sync delegated to executor FirewallHandler")
}

func syncAccessPolicy(session *scheduler.Session) {
	resp, statusCode, err := session.Get(accessPolicyURL, scheduler.DefaultRequestTimeout)
	if err != nil {
		log.Warn().Err(err).Msg("Failed to fetch access policy")
		return
	}
	if statusCode == http.StatusNotFound {
		log.Debug().Msg("Access policy endpoint not available on this server")
		return
	}
	if statusCode < 200 || statusCode >= 300 {
		log.Warn().Int("status_code", statusCode).Msg("Failed to fetch access policy")
		return
	}

	var accessPolicy AccessPolicy
	if err := json.Unmarshal(resp, &accessPolicy); err != nil {
		log.Warn().Err(err).Msg("Failed to parse access policy")
		return
	}

	if authManager != nil {
		if accessPolicy.BlockLocalSudo != nil {
			authManager.UpdateBlockLocalSudo(*accessPolicy.BlockLocalSudo)
		}
		authManager.UpdateDetectLocalAccess(accessPolicy.DetectLocalAccess)
	}
}

// syncRequiredKeys sends hashes to the server and returns the list of categories
// that need syncing. On server error, falls back to all collected categories
// in the original syncers registration order for predictable behavior.
func syncRequiredKeys(session *scheduler.Session, snap syncSnapshot) []string {
	required, err := checkSyncHashes(session, snap.hashes)
	if err != nil {
		log.Debug().Err(err).Msg("Sync-check failed, falling back to full sync.")
		required = make([]string, 0, len(snap.data))
		for _, s := range syncers {
			if _, ok := snap.data[s.Key()]; ok {
				required = append(required, s.Key())
			}
		}
		return required
	}

	// Normalize server-provided keys to the deterministic syncers registration order.
	requiredSet := make(map[string]struct{}, len(required))
	for _, key := range required {
		requiredSet[key] = struct{}{}
	}
	normalized := make([]string, 0, len(required))
	for _, s := range syncers {
		if _, ok := requiredSet[s.Key()]; ok {
			normalized = append(normalized, s.Key())
			delete(requiredSet, s.Key())
		}
	}
	for key := range requiredSet {
		log.Warn().Str("key", key).Msg("Server returned unknown sync category, ignoring.")
	}
	return normalized
}

// checkSyncHashes sends per-category data hashes to the server and returns the
// list of categories that need syncing. On error (old server returning 404,
// network failure, etc.), the caller should fall back to syncing all categories.
func checkSyncHashes(session *scheduler.Session, hashes SyncHashes) ([]string, error) {
	payload := map[string]any{"hashes": hashes}

	resp, statusCode, err := session.Post(syncCheckURL, payload, scheduler.DefaultRequestTimeout)
	if err != nil {
		return nil, fmt.Errorf("sync-check request failed: %w", err)
	}
	if statusCode != http.StatusOK {
		snippet := resp
		if len(snippet) > 256 {
			snippet = snippet[:256]
		}
		return nil, fmt.Errorf("sync-check returned HTTP %d: %s", statusCode, snippet)
	}

	var result struct {
		SyncRequired []string `json:"sync_required"`
	}
	if err := json.Unmarshal(resp, &result); err != nil {
		return nil, fmt.Errorf("sync-check response parse failed: %w", err)
	}

	return result.SyncRequired, nil
}

func compareData(entry commitDef, currentData, remoteData ComparableData, syncHash string) {
	var createData, updateData any

	if remoteData == nil {
		createData = currentData.GetData()
	} else {
		// Compare using GetComparableData() to exclude fields not stored by server
		if !cmp.Equal(currentData.GetComparableData(), remoteData.GetComparableData()) {
			// Transmit using GetData() to include all raw data for server-side processing
			updateData = currentData.GetData()
		}
	}
	h := syncHashHeader(syncHash)
	if createData != nil {
		scheduler.Rqueue.PostWithHeaders(entry.URL, createData, 80, time.Time{}, h)
	} else if updateData != nil {
		scheduler.Rqueue.PatchWithHeaders(entry.URL+remoteData.GetID()+"/", updateData, 80, time.Time{}, h)
	}
}

func compareListData[T ComparableData](entry commitDef, currentData, remoteData []T, syncHash string, rewriteAll bool) {
	h := syncHashHeader(syncHash)

	currentMap := make(map[any]ComparableData)
	for _, currentItem := range currentData {
		currentMap[currentItem.GetKey()] = currentItem
	}

	for _, remoteItem := range remoteData {
		if currentItem, exists := currentMap[remoteItem.GetKey()]; exists {
			// Compare using GetComparableData() to exclude fields not stored by server
			if rewriteAll || !cmp.Equal(currentItem.GetComparableData(), remoteItem.GetComparableData()) {
				// Transmit using GetData() to include all raw data for server-side processing
				scheduler.Rqueue.PatchWithHeaders(entry.URL+remoteItem.GetID()+"/", currentItem.GetData(), 80, time.Time{}, h)
			}
			delete(currentMap, currentItem.GetKey())
		} else {
			scheduler.Rqueue.DeleteWithHeaders(entry.URL+remoteItem.GetID()+"/", nil, 80, time.Time{}, h)
		}
	}

	var createData []any
	for _, currentItem := range currentMap {
		createData = append(createData, currentItem.GetData())
	}
	if len(createData) > 0 {
		scheduler.Rqueue.PostWithHeaders(entry.URL, createData, 80, time.Time{}, h)
	}
}

func collectData() *commitData {
	data := &commitData{
		Version:      version.Version,
		PamVersion:   utils.GetPamVersion(),
		SshdUsePam:   utils.GetSSHDUsePAM(),
		LoginCapture: utils.GetLoginCapture(),
		Capabilities: agentCapabilities(),
	}

	if load, err := getLoadAverage(); err == nil {
		data.Load = load
	} else {
		log.Debug().Err(err).Msg("Failed to retrieve load average.")
	}

	for _, s := range collectionOrder() {
		result, err := s.Collect()
		if err != nil {
			log.Debug().Err(err).Msgf("Failed to collect %s data.", s.Key())
			continue
		}
		assignToCommitData(data, s.Key(), result)
		if hash := s.ComputeHash(result); hash != "" {
			if data.SyncHashes == nil {
				data.SyncHashes = make(SyncHashes, len(syncers))
			}
			data.SyncHashes[s.Key()] = hash
		}
	}

	return data
}

func getLoadAverage() (float64, error) {
	avg, err := load.Avg()
	if err != nil {
		return 0, err
	}
	return avg.Load1, nil
}

func getSystemData() (SystemData, error) {
	cpuInfo, err := cpu.Info()
	if err != nil {
		return SystemData{}, err
	}

	hostInfo, err := host.Info()
	if err != nil {
		return SystemData{}, err
	}

	vm, err := mem.VirtualMemory()
	if err != nil {
		return SystemData{}, err
	}

	cpuPhysicalCores, err := cpu.Counts(false) // physical cores
	if err != nil {
		return SystemData{}, err
	}

	cpuLogicalCores, err := cpu.Counts(true) // logical cores
	if err != nil {
		return SystemData{}, err
	}

	return SystemData{
		UUID:             hostInfo.HostID,
		CPUType:          hostInfo.KernelArch,
		CPUBrand:         cpuInfo[0].ModelName,
		CPUPhysicalCores: cpuPhysicalCores,
		CPULogicalCores:  cpuLogicalCores,
		PhysicalMemory:   vm.Total,
		HardwareVendor:   cpuInfo[0].VendorID,
		HardwareModel:    cpuInfo[0].Model,
		HardwareSerial:   cpuInfo[0].PhysicalID,
		ComputerName:     hostInfo.Hostname,
		Hostname:         hostInfo.Hostname,
		LocalHostname:    hostInfo.Hostname,
	}, nil
}

func getOsData() (OSData, error) {
	major, minor, patch := 0, 0, 0

	hostInfo, err := host.Info()
	if err != nil {
		return OSData{}, err
	}

	versionParts := strings.Split(hostInfo.PlatformVersion, ".")
	if len(versionParts) > 0 {
		major, _ = strconv.Atoi(versionParts[0])
	}
	if len(versionParts) > 1 {
		minor, _ = strconv.Atoi(versionParts[1])
	}
	if len(versionParts) > 2 {
		patch, _ = strconv.Atoi(versionParts[2])
	}

	platform := hostInfo.Platform
	// Use short platform identifier for the Platform field.
	// gopsutil returns full product name on Windows (e.g.,
	// "Microsoft Windows Server 2025 Datacenter") which exceeds
	// the server's field length. Name keeps the full product name.
	shortPlatform := platform
	if runtime.GOOS == "windows" {
		shortPlatform = "windows"
	}

	return OSData{
		Name:         platform,
		Version:      hostInfo.PlatformVersion,
		Major:        major,
		Minor:        minor,
		Patch:        patch,
		Platform:     shortPlatform,
		PlatformLike: utils.PlatformLike,
	}, nil
}

func getTimeData() (TimeData, error) {
	currentTime := time.Now()

	uptime, err := host.Uptime()
	if err != nil {
		return TimeData{}, err
	}

	timezone, _ := currentTime.Zone()

	return TimeData{
		Datetime: currentTime.Format(time.RFC3339),
		Timezone: timezone,
		Uptime:   uptime,
	}, nil
}

func getNetworkInterfaces() ([]Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []Interface{}, err
	}

	return buildInterfaces(ifaces), nil
}

// buildInterfaces maps the interfaces the operating system reports onto the
// ones the agent reports. utils.InventoryInterfaces decides which those are,
// and the traffic collector asks utils for the subset of them it reports
// traffic for, so neither can cover an interface the other does not know.
func buildInterfaces(ifaces []net.Interface) []Interface {
	reported := utils.InventoryInterfaces(listedInterfaces(ifaces))

	interfaces := []Interface{}
	for _, iface := range ifaces {
		if !reported[iface.Name] {
			continue
		}

		mac := iface.HardwareAddr.String()
		interfaces = append(interfaces, Interface{
			Name:      iface.Name,
			Flags:     getFlags(iface),
			MTU:       reportedMTU(iface.MTU),
			Mac:       mac,
			Type:      0, // TODO
			LinkSpeed: 0, // TODO
		})
	}

	return interfaces
}

// listedInterfaces adapts what the standard library lists to what the report
// predicates read. The whole listing is handed over at once, because the rule
// that keeps traffic reporting from covering nothing is about the machine
// rather than about one interface.
func listedInterfaces(ifaces []net.Interface) []utils.Iface {
	listed := make([]utils.Iface, 0, len(ifaces))
	for _, iface := range ifaces {
		listed = append(listed, utils.Iface{
			Name:     iface.Name,
			Mac:      iface.HardwareAddr.String(),
			Loopback: iface.Flags&net.FlagLoopback != 0,
		})
	}

	return listed
}

// reportedMTU returns the MTU to report, or nil when there is none to report.
// net.Interface holds -1 for an adapter whose MTU the operating system does not
// give, which happens on Windows. That is the standard library saying it does
// not know, not a measurement, so the agent leaves the field unset instead of
// reporting a negative number as though it had been measured. The whole
// interface list is reported in one payload, so one such adapter would
// otherwise put every interface in that payload at risk wherever the MTU is
// read as a non-negative quantity.
//
// The interface itself is still reported: an unknown MTU is no reason to leave
// a NIC out of the inventory.
func reportedMTU(mtu int) *int {
	if mtu <= 0 {
		return nil
	}

	return &mtu
}

func getNetworkAddresses() ([]Address, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	reported := utils.InventoryInterfaces(listedInterfaces(ifaces))

	addresses := []Address{}
	for _, iface := range ifaces {
		if !reported[iface.Name] {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			var ip net.IP
			var mask net.IPMask
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
				mask = v.Mask
			case *net.IPAddr:
				ip = v.IP
				mask = ip.DefaultMask()
			}
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			addresses = append(addresses, Address{
				Address:       v4.String(),
				Broadcast:     calculateBroadcastAddress(ip, mask),
				InterfaceName: iface.Name,
				Mask:          net.IP(mask).String(),
			})
		}
	}
	return addresses, nil
}

func getFlags(iface net.Interface) int {
	var flags int
	if iface.Flags&net.FlagUp != 0 {
		flags |= IFF_UP
	}
	if iface.Flags&net.FlagLoopback != 0 {
		flags |= IFF_LOOPBACK
	}
	if iface.Flags&net.FlagPointToPoint != 0 {
		flags |= IFF_POINTOPOINT
	}
	if iface.Flags&net.FlagRunning != 0 {
		flags |= IFF_RUNNING
	}
	return flags
}

// calculateBroadcastAddress returns the IPv4 directed broadcast for ip/mask.
// It indexes ip.To4(), not ip: net.Interfaces() yields the 16-byte
// IPv4-in-IPv6 form, where ip[0:4] is the ::ffff: prefix, not the address.
func calculateBroadcastAddress(ip net.IP, mask net.IPMask) string {
	v4 := ip.To4()
	if v4 == nil || len(mask) != net.IPv4len {
		return ""
	}

	broadcast := make(net.IP, net.IPv4len)
	for i := range v4 {
		broadcast[i] = v4[i] | ^mask[i]
	}

	return broadcast.String()
}

func getDisks() ([]Disk, error) {
	ioCounters, err := disk.IOCounters()
	seen := make(map[string]bool)

	if err != nil {
		return []Disk{}, err
	}

	disks := []Disk{}
	for name, ioCounter := range ioCounters {
		if utils.IsVirtualDisk(name) {
			continue
		}

		baseName := utils.GetDiskBaseName(name)
		if seen[baseName] {
			continue
		}
		seen[baseName] = true

		disks = append(disks, Disk{
			Name:         baseName,
			SerialNumber: ioCounter.SerialNumber,
			Label:        ioCounter.Label,
		})
	}

	slices.SortFunc(disks, func(a, b Disk) int {
		return strings.Compare(a.Name, b.Name)
	})
	return disks, nil
}

func getPartitions() ([]Partition, error) {
	partitions, err := readPartitions()
	if err != nil {
		return []Partition{}, nil
	}
	return partitions, nil
}

// readPartitions is getPartitions for callers that must tell a failed read from an empty host.
func readPartitions() ([]Partition, error) {
	seen := make(map[string]Partition)
	partitions, err := listPartitions(true)
	if err != nil {
		return nil, err
	}

	for _, partition := range partitions {
		if partition.Device == "" { // gopsutil's entry for a Windows drive that is not ready
			continue
		}
		if utils.IsVirtualFileSystem(partition.Device, partition.Fstype, partition.Mountpoint) {
			continue
		}

		if value, exists := seen[partition.Device]; exists {
			value.MountPoints = append(value.MountPoints, partition.Mountpoint)
			seen[partition.Device] = value
			continue
		}
		disk := utils.ParseDiskName(partition.Device)
		seen[partition.Device] = Partition{
			Name:        partition.Device,
			MountPoints: []string{partition.Mountpoint},
			DiskName:    disk,
			Fstype:      partition.Fstype,
		}
	}

	var partitionList []Partition
	for _, partition := range seen {
		slices.Sort(partition.MountPoints)
		partitionList = append(partitionList, partition)
	}
	slices.SortFunc(partitionList, func(a, b Partition) int {
		return strings.Compare(a.Name, b.Name)
	})
	return partitionList, nil
}

// ReportUpgradeStatus posts an "upgraded" event synchronously, so a pinned
// upgrade's health check learns whether the console accepts this agent's
// reports. Any non-2xx answer is an error.
func ReportUpgradeStatus(session *scheduler.Session) error {
	body := map[string]string{
		"reporter":    "alpamon",
		"record":      "upgraded",
		"description": fmt.Sprintf("Upgraded to version %s.", version.Version),
	}
	_, status, err := session.Post(eventURL, body, scheduler.DefaultRequestTimeout)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("status report returned %d", status)
	}
	return nil
}
