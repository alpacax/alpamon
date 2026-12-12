package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/shirou/gopsutil/v4/disk"
	gopsutilnet "github.com/shirou/gopsutil/v4/net"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
)

func TestGetLoadAverage(t *testing.T) {
	avgData, err := getLoadAverage()
	assert.NoError(t, err, "Failed to get load average")

	assert.True(t, avgData >= 0, "Load average should be non-negative.")
}

func TestGetSystemData(t *testing.T) {
	systemData, err := getSystemData()
	assert.NoError(t, err, "Failed to get system data")

	assert.NotEmpty(t, systemData.UUID, "UUID should not be empty.")
	assert.NotEmpty(t, systemData.CPUBrand, "CPUBrand should not be empty.")
	assert.True(t, systemData.CPUPhysicalCores > 0, "Physical CPU cores should be greater than 0.")
	assert.True(t, systemData.CPULogicalCores > 0, "Logical CPU cores should be greater than 0.")
	assert.True(t, systemData.PhysicalMemory > 0, "Physical memory should be greater than 0.")
}

func TestGetOsData(t *testing.T) {
	osData, err := getOsData()
	assert.NoError(t, err, "Failed to get os data")

	assert.NotEmpty(t, osData.Name, "Name should not be empty.")
	assert.NotEmpty(t, osData.Version, "Version should not be empty.")
	assert.True(t, osData.Major >= 0, "Major version should be non-negative.")
	assert.True(t, osData.Minor >= 0, "Minor version should be non-negative.")
	assert.True(t, osData.Patch >= 0, "Patch version should be non-negative.")
	assert.NotEmpty(t, osData.Platform, "Platform should not be empty.")
}

func TestGetTimeData(t *testing.T) {
	timeData, err := getTimeData()
	assert.NoError(t, err, "Failed to get time data")

	assert.NotEmpty(t, timeData.Datetime, "Datetime should not be empty.")
	assert.NotEmpty(t, timeData.Timezone, "Timezone should not be empty.")
	assert.NotNil(t, timeData.Uptime, "Uptime should not be nil.")
}

func TestGetUserData(t *testing.T) {
	userData, err := getUserData()
	assert.NoError(t, err, "Failed to get user data")

	assert.NotEmpty(t, userData, "User data should not be empty.")
	for _, user := range userData {
		assert.NotEmpty(t, user.Username, "Username should not be empty.")
		assert.NotNil(t, user.UID, "uid should not be empty.")
		assert.NotNil(t, user.GID, "GID should not be empty.")
		assert.NotEmpty(t, user.Directory, "Directory should not be empty.")
		// Raw data fields may be nil if the corresponding system file is not readable
		// Server will determine login_enabled from these raw data fields
	}
}

func TestLoadValidShells(t *testing.T) {
	if runtime.GOOS == "windows" {
		// loadValidShells on Windows returns a fixed list of
		// {powershell.exe, cmd.exe, pwsh.exe} — see commit_windows.go.
		// The /etc/shells parsing contract exercised here is Unix-only.
		t.Skip("/etc/shells is Unix-only; Windows has a fixed shell list.")
	}
	// This test verifies that loadValidShells can read and parse the shells file
	// On macOS/Linux, /etc/shells should exist with common shells
	shells := loadValidShells()

	// shells may be nil or empty if /etc/shells is unreadable or lists no shell
	if len(shells) > 0 {
		// Common shells that should be in the file on most systems
		commonShells := []string{"/bin/sh", "/bin/bash", "/bin/zsh"}
		foundAny := slices.ContainsFunc(commonShells, func(s string) bool {
			return slices.Contains(shells, s)
		})
		assert.True(t, foundAny, "At least one common shell should be in /etc/shells")
	}
}

func TestLoadShadowData(t *testing.T) {
	// This test verifies that loadShadowData can attempt to read the shadow file
	// Note: /etc/shadow requires root privileges on most systems
	shadowData := loadShadowData()

	// shadowData may be nil if /etc/shadow is not readable (permission denied)
	// This is expected behavior on non-root execution
	// The function should not panic or error
	// Note: range over nil map is safe and does nothing
	for username, entry := range shadowData {
		assert.NotEmpty(t, username, "Username should not be empty")
		assert.Equal(t, username, entry.username, "Entry username should match key")
		// expireDate is *int64 (may be nil)
	}
}

func TestGetUserDataWithRawFields(t *testing.T) {
	userData, err := getUserData()
	assert.NoError(t, err, "Failed to get user data")

	assert.NotEmpty(t, userData, "User data should not be empty.")
	for _, user := range userData {
		assert.NotEmpty(t, user.Username, "Username should not be empty.")
		// ValidShells will be set if /etc/shells was readable (same for all users)
		// ShadowExpireDate will be set if /etc/shadow was readable
		// These raw data fields enable server-side login_enabled determination
	}
}

func TestGetGroupData(t *testing.T) {
	groupData, err := getGroupData()
	assert.NoError(t, err, "Failed to get group data")

	assert.NotEmpty(t, groupData, "Group data should not be empty.")
	for _, group := range groupData {
		assert.NotEmpty(t, group.GroupName, "GroupName should not be empty.")
		assert.NotNil(t, group.GID, "GID should not be empty.")
	}
}

func TestGetNetworkInterfaces(t *testing.T) {
	networkInterfaces, err := getNetworkInterfaces()
	assert.NoError(t, err, "Failed to get network interfaces")

	// Every machine has at least one interface carrying a hardware address, and
	// a machine that has only interfaces of the kinds the agent leaves out, one
	// running inside a container for instance, reports those rather than none.
	assert.NotEmpty(t, networkInterfaces, "Network interfaces should not be empty.")
	for _, iface := range networkInterfaces {
		assert.NotEmpty(t, iface.Name, "Interface name should not be empty.")
		assert.NotEmpty(t, iface.Mac, "MAC address should not be empty.")
		if iface.MTU != nil {
			assert.Positive(t, *iface.MTU, "A reported MTU should be greater than 0.")
		}
	}
}

func TestBuildInterfacesReportsUnknownMTUAsUnset(t *testing.T) {
	mac, err := net.ParseMAC("02:00:00:00:00:01")
	require.NoError(t, err)

	tests := []struct {
		name      string
		mtu       int
		wantUnset bool
	}{
		{"a known MTU is reported as it is", 1500, false},
		{"a jumbo MTU is reported as it is", 9000, false},
		{"an MTU the operating system did not report is unset", -1, true},
		{"a zero MTU is unset", 0, true},
	}

	ifaces := make([]net.Interface, 0, len(tests))
	for i, tt := range tests {
		ifaces = append(ifaces, net.Interface{
			Index:        i + 1,
			Name:         fmt.Sprintf("mtucheck%d", i),
			MTU:          tt.mtu,
			HardwareAddr: mac,
			Flags:        net.FlagUp,
		})
	}

	got := buildInterfaces(ifaces)
	require.Len(t, got, len(tests), "an unknown MTU must not drop the interface itself")

	payload, err := json.Marshal(got)
	require.NoError(t, err)

	var rows []map[string]any
	require.NoError(t, json.Unmarshal(payload, &rows))
	require.Len(t, rows, len(tests))

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, fmt.Sprintf("mtucheck%d", i), got[i].Name)

			if tt.wantUnset {
				assert.Nil(t, got[i].MTU)
				assert.NotContains(t, rows[i], "mtu", "an unset MTU must not reach the payload")

				return
			}

			require.NotNil(t, got[i].MTU)
			assert.Equal(t, tt.mtu, *got[i].MTU)
			assert.Equal(t, float64(tt.mtu), rows[i]["mtu"])
		})
	}
}

// The inventory and the traffic collector are filtered in one place, so the
// interfaces the agent counts traffic for are always interfaces it has also
// reported as the machine's own.
func TestTrafficInterfacesStayWithinTheReportedInterfaces(t *testing.T) {
	mac, err := net.ParseMAC("02:00:00:00:00:01")
	require.NoError(t, err)

	// Names no machine carries: a real name would be classified by the link
	// kinds of whichever machine runs the test, and both sides would then agree
	// on an answer this test did not choose.
	ifaces := []net.Interface{
		{Index: 1, Name: "nicsetcheck0", MTU: 1500, HardwareAddr: mac, Flags: net.FlagUp},
		{Index: 2, Name: "vethsetcheck0", MTU: 1500, HardwareAddr: mac, Flags: net.FlagUp},
		{Index: 3, Name: "losetcheck0", MTU: 65536, HardwareAddr: mac, Flags: net.FlagUp | net.FlagLoopback},
		{Index: 4, Name: "addresslesssetcheck0", MTU: 1500, Flags: net.FlagUp},
	}

	// What the traffic collector is handed for the same interfaces.
	stats := make(gopsutilnet.InterfaceStatList, 0, len(ifaces))
	for _, iface := range ifaces {
		flags := []string{"up"}
		if iface.Flags&net.FlagLoopback != 0 {
			flags = append(flags, "loopback")
		}

		stats = append(stats, gopsutilnet.InterfaceStat{
			Index:        iface.Index,
			Name:         iface.Name,
			MTU:          iface.MTU,
			HardwareAddr: iface.HardwareAddr.String(),
			Flags:        flags,
		})
	}

	inventory := []string{}
	for _, iface := range buildInterfaces(ifaces) {
		inventory = append(inventory, iface.Name)
	}

	traffic := []string{}
	for name := range utils.FilterVirtualInterface(stats) {
		traffic = append(traffic, name)
	}

	slices.Sort(inventory)
	slices.Sort(traffic)

	assert.Equal(t, []string{"nicsetcheck0"}, inventory,
		"a virtual interface, loopback and an interface with no hardware address are all left out")
	assert.Subset(t, inventory, traffic,
		"traffic is reported only for interfaces the agent also reports")
}

// The sync comparison runs over the value GetComparableData returns, so the MTU
// has to be compared by what it points at and not by which pointer it is.
func TestInterfaceComparisonFollowsTheMTUValue(t *testing.T) {
	mtu, sameMTU, otherMTU := 1500, 1500, 9000
	iface := Interface{Name: "eth0", Mac: "02:00:00:00:00:01", MTU: &mtu}

	same := iface
	same.MTU = &sameMTU
	assert.True(t, cmp.Equal(iface.GetComparableData(), same.GetComparableData()),
		"the same MTU held in two pointers should compare equal")

	other := iface
	other.MTU = &otherMTU
	assert.False(t, cmp.Equal(iface.GetComparableData(), other.GetComparableData()),
		"a different MTU should compare unequal")

	unset := iface
	unset.MTU = nil
	assert.False(t, cmp.Equal(iface.GetComparableData(), unset.GetComparableData()),
		"an unset MTU should compare unequal to a reported one")
}

func TestGetNetworkAddresses(t *testing.T) {
	addresses, err := getNetworkAddresses()
	assert.NoError(t, err, "Failed to get network addresses")

	assert.NotEmpty(t, addresses, "Network addresses should not be empty.")
	for _, addr := range addresses {
		assert.NotEmpty(t, addr.Address, "Address should not be empty.")
		assert.NotEmpty(t, addr.Broadcast, "Broadcast address should not be empty.")
		assert.NotEmpty(t, addr.InterfaceName, "Interface name should not be empty.")
		assert.NotEmpty(t, addr.Mask, "Mask should not be empty.")

		mask := net.IPMask(net.ParseIP(addr.Mask).To4())
		ip := net.ParseIP(addr.Address)
		bcast := net.ParseIP(addr.Broadcast)
		assert.Equal(t, ip.Mask(mask), bcast.Mask(mask),
			"Broadcast should be on the same network as the address.")
	}
}

func TestCalculateBroadcastAddress(t *testing.T) {
	tests := []struct {
		name string
		ip   net.IP
		mask net.IPMask
		want string
	}{
		// net.Interfaces() yields 16-byte IPv4-in-IPv6 IPs on all platforms
		{name: "16-byte IP /24", ip: net.IPv4(192, 168, 1, 10), mask: net.CIDRMask(24, 32), want: "192.168.1.255"},
		{name: "4-byte IP /24", ip: net.IPv4(192, 168, 1, 10).To4(), mask: net.CIDRMask(24, 32), want: "192.168.1.255"},
		{name: "16-byte IP /8", ip: net.IPv4(127, 0, 0, 1), mask: net.CIDRMask(8, 32), want: "127.255.255.255"},
		{name: "4-byte IP /8", ip: net.IPv4(127, 0, 0, 1).To4(), mask: net.CIDRMask(8, 32), want: "127.255.255.255"},
		{name: "16-byte IP /16", ip: net.IPv4(172, 17, 0, 2), mask: net.CIDRMask(16, 32), want: "172.17.255.255"},
		{name: "16-byte IP /32", ip: net.IPv4(10, 1, 0, 28), mask: net.CIDRMask(32, 32), want: "10.1.0.28"},
		{name: "IPv6 address", ip: net.ParseIP("2001:db8::1"), mask: net.CIDRMask(24, 32), want: ""},
		{name: "16-byte mask", ip: net.IPv4(192, 168, 1, 10), mask: net.CIDRMask(64, 128), want: ""},
		{name: "nil mask", ip: net.IPv4(192, 168, 1, 10), mask: nil, want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, calculateBroadcastAddress(tc.ip, tc.mask))
		})
	}
}

func TestUserDataGetComparableData(t *testing.T) {
	expireDate := int64(20000)
	user := UserData{
		ID:               "test-id",
		Username:         "testuser",
		UID:              1001,
		GID:              1001,
		Directory:        "/home/testuser",
		Shell:            "/bin/bash",
		ShadowExpireDate: &expireDate,
		ValidShells:      []string{"/bin/bash", "/bin/sh"},
	}

	// GetData should include all fields (for transmission)
	data := user.GetData().(UserData)
	assert.Equal(t, "testuser", data.Username)
	assert.Equal(t, 1001, data.UID)
	assert.Equal(t, "/bin/bash", data.Shell)
	assert.NotNil(t, data.ShadowExpireDate, "GetData should include ShadowExpireDate")
	assert.NotNil(t, data.ValidShells, "GetData should include ValidShells")
	assert.Equal(t, 2, len(data.ValidShells))

	// GetComparableData should exclude ValidShells (for comparison)
	comparable := user.GetComparableData().(UserData)
	assert.Equal(t, "testuser", comparable.Username)
	assert.Equal(t, 1001, comparable.UID)
	assert.Equal(t, "/bin/bash", comparable.Shell)
	assert.NotNil(t, comparable.ShadowExpireDate, "GetComparableData should include ShadowExpireDate (server stores it)")
	assert.Nil(t, comparable.ValidShells, "GetComparableData should exclude ValidShells (server doesn't store it)")
}

func TestCompareUserDataNoUnnecessaryPatch(t *testing.T) {
	expireDate := int64(20000)

	// Remote data from server (has shadow_expire_date, no valid_shells)
	remoteData := UserData{
		ID:               "1",
		Username:         "testuser",
		UID:              1001,
		GID:              1001,
		Directory:        "/home/testuser",
		Shell:            "/bin/bash",
		ShadowExpireDate: &expireDate,
		// ValidShells is nil - server doesn't store this field
	}

	// Current data from system (has all raw data)
	currentData := UserData{
		Username:         "testuser",
		UID:              1001,
		GID:              1001,
		Directory:        "/home/testuser",
		Shell:            "/bin/bash",
		ShadowExpireDate: &expireDate,
		ValidShells:      []string{"/bin/bash", "/bin/sh"},
	}

	// GetComparableData() should make them equal (excluding ValidShells)
	currentComparable := currentData.GetComparableData().(UserData)
	remoteComparable := remoteData.GetComparableData().(UserData)

	// Both should have ShadowExpireDate
	assert.NotNil(t, currentComparable.ShadowExpireDate)
	assert.NotNil(t, remoteComparable.ShadowExpireDate)

	// Both should have nil ValidShells
	assert.Nil(t, currentComparable.ValidShells)
	assert.Nil(t, remoteComparable.ValidShells)

	// They should be equal when compared
	assert.Equal(t, currentComparable, remoteComparable, "Comparable data should be equal")
}

func TestCompareUserDataDetectRealChanges(t *testing.T) {
	expireDate := int64(20000)
	newExpireDate := int64(30000)

	// Remote data from server
	remoteData := UserData{
		ID:               "1",
		Username:         "testuser",
		UID:              1001,
		GID:              1001,
		Directory:        "/home/testuser",
		Shell:            "/bin/bash",
		ShadowExpireDate: &expireDate,
	}

	// Current data with changed shell
	currentDataShellChanged := UserData{
		Username:         "testuser",
		UID:              1001,
		GID:              1001,
		Directory:        "/home/testuser",
		Shell:            "/bin/zsh", // Changed
		ShadowExpireDate: &expireDate,
		ValidShells:      []string{"/bin/bash", "/bin/zsh"},
	}

	// Current data with changed expire date
	currentDataExpireChanged := UserData{
		Username:         "testuser",
		UID:              1001,
		GID:              1001,
		Directory:        "/home/testuser",
		Shell:            "/bin/bash",
		ShadowExpireDate: &newExpireDate, // Changed
		ValidShells:      []string{"/bin/bash"},
	}

	// Shell change should be detected
	assert.NotEqual(t,
		currentDataShellChanged.GetComparableData(),
		remoteData.GetComparableData(),
		"Shell change should be detected")

	// Expire date change should be detected
	assert.NotEqual(t,
		currentDataExpireChanged.GetComparableData(),
		remoteData.GetComparableData(),
		"ShadowExpireDate change should be detected")
}

func TestTimeDataGetData(t *testing.T) {
	timeData := TimeData{
		ID:       "test-id",
		Datetime: "2024-01-01T00:00:00Z",
		BootTime: 1704067200,
		Timezone: "Asia/Seoul",
		Uptime:   86400,
	}

	// GetData should include Datetime, Timezone, and Uptime (for transmission)
	data := timeData.GetData().(TimeData)
	assert.Equal(t, "2024-01-01T00:00:00Z", data.Datetime)
	assert.Equal(t, "Asia/Seoul", data.Timezone)
	assert.Equal(t, uint64(86400), data.Uptime)
}

func TestTimeDataComparison(t *testing.T) {
	remote := TimeData{Datetime: "2026-12-11T09:00:00Z", Timezone: "UTC", Uptime: 3600}
	for _, tt := range []struct {
		name     string
		datetime string
		uptime   uint64
		timezone string
		equal    bool
	}{
		{"new boot an hour later", "2026-12-11T10:01:00Z", 3660, "UTC", false},
		{"same boot after update", "2026-12-11T10:01:00Z", 7260, "UTC", true},
		{"60 seconds ahead", "2026-12-11T10:01:00Z", 7200, "UTC", true},
		{"60 seconds behind", "2026-12-11T10:01:00Z", 7320, "UTC", true},
		{"120 second boundary", "2026-12-11T10:02:00Z", 7200, "UTC", true},
		{"beyond 120 seconds", "2026-12-11T10:02:01Z", 7200, "UTC", false},
		{"timezone changed", "2026-12-11T19:00:00+09:00", 7200, "KST", false},
		{"zero uptime", "2026-12-11T08:00:00Z", 0, "UTC", true},
		{"missing datetime", "", 7200, "UTC", false},
		{"invalid datetime", "invalid", 7200, "UTC", false},
		{"invalid uptime", "2026-12-11T10:00:00Z", ^uint64(0), "UTC", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			current := TimeData{Datetime: tt.datetime, Timezone: tt.timezone, Uptime: tt.uptime}
			assert.Equal(t, tt.equal, cmp.Equal(current.GetComparableData(), remote.GetComparableData()))
			assert.Equal(t, tt.equal, cmp.Equal(remote.GetComparableData(), current.GetComparableData()))
		})
	}
}

func TestSyncRequiredKeysChecksTimeWhenHashesMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, syncCheckURL, r.URL.Path)
		_, err := w.Write([]byte(`{"sync_required":[]}`))
		assert.NoError(t, err)
	}))
	t.Cleanup(srv.Close)

	session := &scheduler.Session{BaseURL: srv.URL, Client: srv.Client()}
	assert.Equal(t, []string{"time"}, syncRequiredKeys(session, collectSnapshot([]string{"os", "time"})))
}

func TestOtherTypesGetComparableData(t *testing.T) {
	// For other types, GetComparableData should return same as GetData

	// SystemData
	sysData := SystemData{UUID: "test-uuid", Hostname: "testhost"}
	assert.Equal(t, sysData.GetData(), sysData.GetComparableData())

	// OSData
	osData := OSData{Name: "linux", Version: "5.0"}
	assert.Equal(t, osData.GetData(), osData.GetComparableData())

	// GroupData
	groupData := GroupData{GID: 1000, GroupName: "testgroup"}
	assert.Equal(t, groupData.GetData(), groupData.GetComparableData())

	// Interface
	ifaceData := Interface{Name: "eth0", Mac: "00:00:00:00:00:00"}
	assert.Equal(t, ifaceData.GetData(), ifaceData.GetComparableData())
}

func TestSyncers(t *testing.T) {
	expectedKeys := []string{
		"info", "os", "time", "groups", "users",
		"interfaces", "addresses", "disks", "partitions",
	}

	assert.Len(t, syncers, len(expectedKeys), "Should have 9 syncers")

	// Verify all keys are present and unique
	seen := make(map[string]bool)
	for _, s := range syncers {
		key := s.Key()
		assert.False(t, seen[key], "Duplicate syncer key: %s", key)
		seen[key] = true
		assert.Contains(t, expectedKeys, key, "Unexpected syncer key: %s", key)

		// Verify Def() returns a valid commitDef
		def := s.Def()
		assert.NotEmpty(t, def.URL, "Syncer %s should have a URL", key)
		assert.NotEmpty(t, def.URLSuffix, "Syncer %s should have a URLSuffix", key)
	}

	for _, expected := range expectedKeys {
		assert.True(t, seen[expected], "Missing syncer for key: %s", expected)
	}
}

func TestSyncerFKOrdering(t *testing.T) {
	// Server-side FK constraints require parent categories to be synced
	// before their children. syncRequiredKeys normalizes to syncers
	// registration order, so this order is the authoritative processing order.
	keyOrder := make([]string, len(syncers))
	for i, s := range syncers {
		keyOrder[i] = s.Key()
	}

	indexOf := func(key string) int {
		for i, k := range keyOrder {
			if k == key {
				return i
			}
		}
		t.Fatalf("syncer key %q not found in registration order", key)
		return -1
	}

	// groups → users (SystemUser.group FK)
	assert.Less(t, indexOf("groups"), indexOf("users"),
		"groups must be synced before users (SystemUser.group FK)")
	// interfaces → addresses (InterfaceAddress.interface FK, hard fail)
	assert.Less(t, indexOf("interfaces"), indexOf("addresses"),
		"interfaces must be synced before addresses (InterfaceAddress.interface FK)")
	// disks → partitions (Partition.disk FK)
	assert.Less(t, indexOf("disks"), indexOf("partitions"),
		"disks must be synced before partitions (Partition.disk FK)")
}

func TestCollectEssentialDataOnlyIncludesEssentialCategories(t *testing.T) {
	data := collectEssentialData()

	// Essential fields must be populated.
	// Skip if collection fails in constrained environments (e.g., limited procfs in CI).
	assert.NotEmpty(t, data.Version, "Version should be set")
	if data.Info.UUID == "" || data.OS.Name == "" {
		t.Skip("skipping: essential data collection failed in this environment")
	}

	// Deferred fields must be nil/empty (omitempty will exclude them).
	assert.Nil(t, data.Time, "Time (deferred) should not be collected")
	assert.Empty(t, data.Users, "Users (deferred) should not be collected")
	assert.Empty(t, data.Groups, "Groups (deferred) should not be collected")
	assert.Empty(t, data.Interfaces, "Interfaces (deferred) should not be collected")
	assert.Empty(t, data.Addresses, "Addresses (deferred) should not be collected")
	assert.Empty(t, data.Disks, "Disks (deferred) should not be collected")
	assert.Empty(t, data.Partitions, "Partitions (deferred) should not be collected")

	// SyncHashes should only contain essential keys.
	for key := range data.SyncHashes {
		assert.True(t, essentialSyncKeys[key],
			"SyncHashes should only contain essential keys, got %s", key)
	}

	// Verify omitempty: marshaled JSON should not contain deferred fields.
	jsonBytes, err := json.Marshal(data)
	assert.NoError(t, err)
	jsonStr := string(jsonBytes)
	assert.NotContains(t, jsonStr, `"time"`, "Lightweight commit JSON should not contain time")
	assert.NotContains(t, jsonStr, `"users"`, "Lightweight commit JSON should not contain users")
	assert.NotContains(t, jsonStr, `"groups"`, "Lightweight commit JSON should not contain groups")
	assert.Contains(t, jsonStr, `"info"`, "Lightweight commit JSON should contain info")
	assert.Contains(t, jsonStr, `"os"`, "Lightweight commit JSON should contain os")
}

func TestSyncerCollect(t *testing.T) {
	for _, s := range syncers {
		// Collect may fail in certain environments (e.g., limited procfs or permissions in CI).
		// This test verifies that all syncers are wired correctly and Collect can be invoked.
		result, err := s.Collect()
		if err != nil {
			t.Logf("Collect returned error for %s: %v (allowed in this test)", s.Key(), err)
		}
		_ = result
	}
}

func TestComputeFingerprint(t *testing.T) {
	data := map[string]string{"key": "value"}
	hash := computeFingerprint(data)

	assert.True(t, strings.HasPrefix(hash, "sha256:"), "Hash should have sha256: prefix")
	assert.Len(t, hash, 7+64, "sha256: prefix (7) + 64 hex chars")

	// Determinism: same input produces same hash
	hash2 := computeFingerprint(data)
	assert.Equal(t, hash, hash2, "Same input should produce same hash")

	// Different input produces different hash
	hash3 := computeFingerprint(map[string]string{"key": "other"})
	assert.NotEqual(t, hash, hash3, "Different input should produce different hash")
}

func TestComputeFingerprintEmptyOnError(t *testing.T) {
	// Channels cannot be marshaled to JSON
	hash := computeFingerprint(make(chan int))
	assert.Equal(t, "", hash, "Should return empty string on marshal error")
}

func TestSyncerComputeHash(t *testing.T) {
	for _, s := range syncers {
		result, err := s.Collect()
		if err != nil {
			t.Logf("Collect returned error for %s: %v (skipping hash test)", s.Key(), err)
			continue
		}
		hash := s.ComputeHash(result)
		assert.True(t, strings.HasPrefix(hash, "sha256:"),
			"Syncer %s should produce sha256-prefixed hash, got: %s", s.Key(), hash)
		assert.Len(t, hash, 7+64,
			"Syncer %s hash should be 71 chars (sha256: + 64 hex)", s.Key())
	}
}

func TestTimeSyncerComputeHash(t *testing.T) {
	timeSyncer := syncerMap["time"]
	assert.NotNil(t, timeSyncer, "time syncer should exist")

	// Same timezone, different datetime/uptime should produce same hash
	time1 := TimeData{Datetime: "2024-01-01T00:00:00Z", Timezone: "Asia/Seoul", Uptime: 86400}
	time2 := TimeData{Datetime: "2024-01-01T01:00:00Z", Timezone: "Asia/Seoul", Uptime: 90000}
	assert.Equal(t, timeSyncer.ComputeHash(time1), timeSyncer.ComputeHash(time2),
		"Same timezone with different datetime/uptime should produce same hash")

	// Different timezone should produce different hash
	time3 := TimeData{Datetime: "2024-01-01T00:00:00Z", Timezone: "US/Pacific", Uptime: 86400}
	assert.NotEqual(t, timeSyncer.ComputeHash(time1), timeSyncer.ComputeHash(time3),
		"Different timezone should produce different hash")
}

func TestCollectDataIncludesSyncHashes(t *testing.T) {
	data := collectData()

	// Skip if no syncer can collect in this environment (e.g., constrained CI/container).
	if len(data.SyncHashes) == 0 {
		t.Skip("skipping: no syncer Collect() succeeded in this environment")
	}

	// Validate entries without re-running Collect() to avoid non-determinism.
	validKeys := make(map[string]struct{}, len(syncers))
	for _, s := range syncers {
		validKeys[s.Key()] = struct{}{}
	}

	assert.LessOrEqual(t, len(data.SyncHashes), len(syncers),
		"SyncHashes should not contain more entries than syncers")

	for key, hash := range data.SyncHashes {
		_, ok := validKeys[key]
		assert.True(t, ok, "SyncHashes key %s should be a known syncer key", key)
		assert.NotEmpty(t, hash, "Hash for %s should not be empty", key)
		assert.True(t, strings.HasPrefix(hash, "sha256:"),
			"Hash for %s should have sha256: prefix, got %s", key, hash)
		assert.Len(t, hash, 7+64,
			"Hash for %s should be 71 chars (sha256: + 64 hex), got %d", key, len(hash))
	}

	// Verify sync_hashes is present in marshaled JSON.
	jsonBytes, err := json.Marshal(data)
	assert.NoError(t, err)
	assert.Contains(t, string(jsonBytes), `"sync_hashes"`,
		"Marshaled commit payload should contain sync_hashes field")
}

func TestComputeFingerprintStructDeterminism(t *testing.T) {
	// Verify struct field ordering is deterministic across calls
	data := SystemData{
		UUID:             "test-uuid",
		CPUType:          "x86_64",
		CPUBrand:         "Intel",
		CPUPhysicalCores: 4,
		CPULogicalCores:  8,
		PhysicalMemory:   16000000000,
		Hostname:         "testhost",
	}

	hashes := make(map[string]bool)
	for range 100 {
		hashes[computeFingerprint(data)] = true
	}
	assert.Len(t, hashes, 1, "Same struct should always produce the same hash")
}

// TestSshdUsePamWireShape pins the sync/commit wire contract with
// alpacon-server: "yes", "no", or an explicit null. The key must be present
// even when undeterminable, because the server preserves the previous value
// for an absent key and the stale value would keep claiming that PAM-based
// detection still covers a host that has lost sshd.
func TestSshdUsePamWireShape(t *testing.T) {
	yes, no := "yes", "no"
	tests := []struct {
		name  string
		value *string
		want  string
	}{
		{"yes", &yes, `"sshd_use_pam":"yes"`},
		{"no", &no, `"sshd_use_pam":"no"`},
		{"undeterminable", nil, `"sshd_use_pam":null`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, err := json.Marshal(ServerData{SshdUsePam: tt.value})
			assert.NoError(t, err)
			assert.Contains(t, string(server), tt.want)

			commit, err := json.Marshal(commitData{SshdUsePam: tt.value})
			assert.NoError(t, err)
			assert.Contains(t, string(commit), tt.want)
		})
	}
}

// TestLoginCaptureWireShape pins the login_capture key on both report bodies:
// present as an object when the agent collected the block, absent otherwise
// (non-Linux builds, or a failed check), and never touching the existing
// pam_version and sshd_use_pam keys.
func TestLoginCaptureWireShape(t *testing.T) {
	yes := "yes"
	block := &utils.LoginCapture{
		Schema:     1,
		PAMModule:  utils.PAMModulePresent,
		Hooks:      utils.LoginCaptureHooks{SSHD: utils.HookRegistered, Login: utils.HookRegistered, Su: utils.HookRegistered},
		SSHDUsePAM: &yes,
	}
	want := `{"schema":1,"pam_module":"present","hooks":{"sshd":"registered","login":"registered","su":"registered"},"sshd_use_pam":"yes"}`

	for _, body := range []any{
		ServerData{PamVersion: "1.2.0", SshdUsePam: &yes, LoginCapture: block},
		commitData{PamVersion: "1.2.0", SshdUsePam: &yes, LoginCapture: block},
	} {
		data, err := json.Marshal(body)
		require.NoError(t, err)
		var decoded map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(data, &decoded))
		assert.JSONEq(t, want, string(decoded["login_capture"]))
		assert.JSONEq(t, `"1.2.0"`, string(decoded["pam_version"]))
		assert.JSONEq(t, `"yes"`, string(decoded["sshd_use_pam"]))
	}

	for _, body := range []any{ServerData{}, commitData{}} {
		data, err := json.Marshal(body)
		require.NoError(t, err)
		assert.NotContains(t, string(data), "login_capture")
		assert.Contains(t, string(data), `"sshd_use_pam":null`)
	}
}

// TestCapabilitiesWireShape pins the capabilities key on both report bodies:
// a JSON list that names file_exec exactly when the file lane is compiled in,
// present even when empty, and leaving every other key as it was.
func TestCapabilitiesWireShape(t *testing.T) {
	// Restates the build constraint on purpose: deriving want from
	// fileExecCompiled would make the check agree with itself.
	want := `["work_session_control_v1"]`
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		want = `["file_exec","work_session_control_v1"]`
	}

	bodies := []any{newServerData(0.5), collectData()}
	if essential := collectEssentialData(); essential != nil {
		bodies = append(bodies, essential)
	} else {
		t.Log("essential data collection failed in this environment; checking the other bodies only")
	}
	for _, body := range bodies {
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		var decoded map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(encoded, &decoded))
		assert.JSONEq(t, want, string(decoded["capabilities"]))
	}

	yes := "yes"
	encoded, err := json.Marshal(ServerData{
		Version: "2.6.0", PamVersion: "1.2.0", SshdUsePam: &yes, Load: 0.5,
		Capabilities: []string{capabilityFileExec},
	})
	require.NoError(t, err)
	assert.JSONEq(t,
		`{"version":"2.6.0","pam_version":"1.2.0","sshd_use_pam":"yes","load":0.5,"capabilities":["file_exec"]}`,
		string(encoded))

	encoded, err = json.Marshal(commitData{Version: "2.6.0", Capabilities: []string{capabilityFileExec}})
	require.NoError(t, err)
	var decoded map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	assert.ElementsMatch(t,
		[]string{"version", "sshd_use_pam", "load", "capabilities", "info", "os"},
		slices.Collect(maps.Keys(decoded)))
}

// TestFileExecCapabilityMatchesTheLane ties the reported flag to the platforms
// where the file lane can actually run, so adding a platform to one and not
// the other fails here.
func TestFileExecCapabilityMatchesTheLane(t *testing.T) {
	_, err := common.VerifiedFilePath()
	assert.Equal(t, err == nil, fileExecCompiled,
		"fileExecCompiled must follow the platforms where VerifiedFilePath succeeds")
}

func TestRetryInitialCommit_CommitsWhenTheLightweightCommitNeverLanded(t *testing.T) {
	calls := 0

	retryInitialCommit(t.Context(), false, func() { calls++ })

	assert.Equal(t, 1, calls)
}

func TestRetryInitialCommit_SkipsWhenTheLightweightCommitLanded(t *testing.T) {
	calls := 0

	retryInitialCommit(t.Context(), true, func() { calls++ })

	assert.Zero(t, calls)
}

func TestRetryInitialCommit_SkipsDuringShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls := 0

	retryInitialCommit(ctx, false, func() { calls++ })

	assert.Zero(t, calls)
}

func TestGetPartitionsLeavesOutAPartitionWithNoDevice(t *testing.T) {
	original := listPartitions
	t.Cleanup(func() { listPartitions = original })
	listPartitions = func(bool) ([]disk.PartitionStat, error) {
		return []disk.PartitionStat{
			{Device: `C:\`, Mountpoint: `C:\`, Fstype: "NTFS"},
			{}, // what gopsutil returns for a Windows drive that is not ready
		}, nil
	}

	partitions, err := getPartitions()

	require.NoError(t, err)
	assert.Equal(t, []Partition{
		{Name: `C:\`, MountPoints: []string{`C:\`}, DiskName: "C", Fstype: "NTFS"},
	}, partitions)
}

func TestGetPartitionsGroupsMountPointsByDeviceAndSortsByName(t *testing.T) {
	original := listPartitions
	t.Cleanup(func() { listPartitions = original })
	listPartitions = func(bool) ([]disk.PartitionStat, error) {
		return []disk.PartitionStat{
			{Device: "/dev/sdb1", Mountpoint: "/data", Fstype: "xfs"},
			{Device: "/dev/sda1", Mountpoint: "/home", Fstype: "ext4"},
			{Device: "/dev/sda1", Mountpoint: "/", Fstype: "ext4"},
			{Device: "tmpfs", Mountpoint: "/run", Fstype: "tmpfs"},
		}, nil
	}

	partitions, err := getPartitions()

	require.NoError(t, err)
	assert.Equal(t, []Partition{
		{Name: "/dev/sda1", MountPoints: []string{"/", "/home"}, DiskName: "sda", Fstype: "ext4"},
		{Name: "/dev/sdb1", MountPoints: []string{"/data"}, DiskName: "sdb", Fstype: "xfs"},
	}, partitions)
}
