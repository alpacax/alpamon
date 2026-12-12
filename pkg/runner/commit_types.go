package runner

import (
	"time"

	"github.com/alpacax/alpamon/v2/pkg/utils"
)

const bootTimeTolerance = 120 * time.Second

// SyncHashes maps sync category keys to their SHA-256 content hashes.
type SyncHashes map[string]string

type commitDef struct {
	URL       string `json:"url"`
	URLSuffix string `json:"url_suffix"`
}

var commitDefs = map[string]commitDef{
	"server": {
		URL:       "/api/servers/servers/",
		URLSuffix: "-/sync/",
	},
	"info": {
		URL:       "/api/proc/info/",
		URLSuffix: "-/sync/",
	},
	"os": {
		URL:       "/api/proc/os/",
		URLSuffix: "-/sync/",
	},
	"time": {
		URL:       "/api/proc/time/",
		URLSuffix: "-/sync/",
	},
	"groups": {
		URL:       "/api/proc/groups/",
		URLSuffix: "sync/",
	},
	"users": {
		URL:       "/api/proc/users/",
		URLSuffix: "sync/",
	},
	"interfaces": {
		URL:       "/api/proc/interfaces/",
		URLSuffix: "sync/",
	},
	"addresses": {
		URL:       "/api/proc/addresses/",
		URLSuffix: "sync/",
	},
	"disks": {
		URL:       "/api/proc/disks/",
		URLSuffix: "sync/",
	},
	"partitions": {
		URL:       "/api/proc/partitions/",
		URLSuffix: "sync/",
	},
	"firewall": {
		URL:       "/api/firewall/agent/",
		URLSuffix: "sync/",
	},
}

type ServerData struct {
	Version    string `json:"version"`
	PamVersion string `json:"pam_version,omitempty"`
	// SshdUsePam carries "yes", "no", or null. It deliberately has no
	// omitempty: the server preserves the previous value for an absent key,
	// so omitting the field on a host that has lost sshd (package removed,
	// sshd -T now failing) would leave the console showing the last known
	// answer forever. This field's whole job is reporting when PAM-based
	// detection is structurally bypassed, so it has to be able to go stale
	// loudly rather than quietly.
	SshdUsePam *string `json:"sshd_use_pam"`
	Load       float64 `json:"load"`
	// LoginCapture is omitted when nil (non-Linux builds, or a failed
	// check), leaving the server with pam_version and sshd_use_pam alone,
	// from which it never reads a host as covered. Servers that predate the
	// key ignore it.
	LoginCapture *utils.LoginCapture `json:"login_capture,omitempty"`
	// Capabilities lists the execution lanes this build runs (see
	// agentCapabilities). It has no omitempty: an empty list says the agent
	// reports capabilities and has none, which an absent key cannot. Agents
	// that predate the key send nothing, and servers that predate it ignore it.
	Capabilities []string `json:"capabilities"`
}

type SystemData struct {
	ID               string `json:"id,omitempty"`
	UUID             string `json:"uuid"`
	CPUType          string `json:"cpu_type"`
	CPUBrand         string `json:"cpu_brand"`
	CPUPhysicalCores int    `json:"cpu_physical_cores"`
	CPULogicalCores  int    `json:"cpu_logical_cores"`
	PhysicalMemory   uint64 `json:"physical_memory"`
	HardwareVendor   string `json:"hardware_vendor"`
	HardwareModel    string `json:"hardware_model"`
	HardwareSerial   string `json:"hardware_serial"`
	ComputerName     string `json:"computer_name"`
	Hostname         string `json:"hostname"`
	LocalHostname    string `json:"local_hostname"`
}

type OSData struct {
	ID           string `json:"id,omitempty"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	Major        int    `json:"major"`
	Minor        int    `json:"minor"`
	Patch        int    `json:"patch"`
	Platform     string `json:"platform"`
	PlatformLike string `json:"platform_like"`
}

type TimeData struct {
	ID       string `json:"id,omitempty"`
	Datetime string `json:"datetime"`
	BootTime uint64 `json:"boot_time"`
	Timezone string `json:"timezone"`
	Uptime   uint64 `json:"uptime"`
}

type UserData struct {
	ID               string   `json:"id,omitempty"`
	UID              int      `json:"uid"`
	GID              int      `json:"gid"`
	Username         string   `json:"username"`
	Description      string   `json:"description"`
	Directory        string   `json:"directory"`
	Shell            string   `json:"shell"`
	ShadowExpireDate *int64   `json:"shadow_expire_date,omitempty"` // /etc/shadow: raw expiration date (days since epoch)
	ValidShells      []string `json:"valid_shells,omitzero"`        // /etc/shells list; nil (unreadable) is omitted, empty is sent
}

type GroupData struct {
	ID        string `json:"id,omitempty"`
	GID       int    `json:"gid"`
	GroupName string `json:"groupname"`
}

type Interface struct {
	ID        string `json:"id,omitempty"`
	Name      string `json:"name"`
	Mac       string `json:"mac"`
	Type      int    `json:"type"`
	Flags     int    `json:"flags"`
	MTU       *int   `json:"mtu,omitempty"` // nil when the operating system reported no MTU; see reportedMTU
	LinkSpeed int    `json:"link_speed"`
}

type Address struct {
	ID            string `json:"id,omitempty"`
	Address       string `json:"address"`
	Broadcast     string `json:"broadcast"`
	InterfaceName string `json:"interface_name,omitempty"`
	Mask          string `json:"mask"`
}

type Disk struct {
	ID           string `json:"id,omitempty"`
	Name         string `json:"name"`
	SerialNumber string `json:"serial_number"`
	Label        string `json:"label"`
}

type Partition struct {
	ID          string   `json:"id,omitempty"`
	MountPoints []string `json:"mount_points"`
	Name        string   `json:"name"`
	DiskName    string   `json:"disk_name"`
	Fstype      string   `json:"fs_type"`
	IsVirtual   bool     `json:"is_virtual"`
}

// shadowEntry represents a parsed /etc/shadow entry (internal use only)
type shadowEntry struct {
	username   string
	expireDate *int64 //nolint:unused // read only by commit_linux.go; days since epoch, nil if not set
}

type AccessPolicy struct {
	BlockLocalSudo    *bool `json:"block_local_sudo"`
	DetectLocalAccess bool  `json:"detect_local_access"`
}

type commitData struct {
	Version    string  `json:"version"`
	PamVersion string  `json:"pam_version,omitempty"`
	SshdUsePam *string `json:"sshd_use_pam"` // no omitempty; see ServerData
	Load       float64 `json:"load"`
	// LoginCapture is omitted when nil; see ServerData.
	LoginCapture *utils.LoginCapture `json:"login_capture,omitempty"`
	Capabilities []string            `json:"capabilities"` // no omitempty; see ServerData
	Info         SystemData          `json:"info"`
	OS           OSData              `json:"os"`
	Time         *TimeData           `json:"time,omitempty"`
	Users        []UserData          `json:"users,omitempty"`
	Groups       []GroupData         `json:"groups,omitempty"`
	Interfaces   []Interface         `json:"interfaces,omitempty"`
	Addresses    []Address           `json:"addresses,omitempty"`
	Disks        []Disk              `json:"disks,omitempty"`
	Partitions   []Partition         `json:"partitions,omitempty"`
	SyncHashes   SyncHashes          `json:"sync_hashes,omitempty"`
}

// Defines the ComparableData interface for comparing different types.
// Ensures data retrieval for each key, excluding the ID field, while minimizing the use of reflection for better performance.
type ComparableData interface {
	GetID() string
	GetKey() any
	GetData() ComparableData           // For transmission (includes all raw data)
	GetComparableData() ComparableData // For comparison (excludes fields not stored by server)
}

func (s SystemData) GetID() string {
	return s.ID
}

func (s SystemData) GetKey() any {
	return s.UUID
}

func (s SystemData) GetData() ComparableData {
	return SystemData{
		UUID:             s.UUID,
		CPUType:          s.CPUType,
		CPUBrand:         s.CPUBrand,
		CPUPhysicalCores: s.CPUPhysicalCores,
		CPULogicalCores:  s.CPULogicalCores,
		PhysicalMemory:   s.PhysicalMemory,
		HardwareVendor:   s.HardwareVendor,
		HardwareModel:    s.HardwareModel,
		HardwareSerial:   s.HardwareSerial,
		ComputerName:     s.ComputerName,
		Hostname:         s.Hostname,
		LocalHostname:    s.LocalHostname,
	}
}

func (s SystemData) GetComparableData() ComparableData {
	return s.GetData()
}

func (o OSData) GetID() string {
	return o.ID
}

func (o OSData) GetKey() any {
	return o.Name
}

func (o OSData) GetData() ComparableData {
	return OSData{
		Name:         o.Name,
		Version:      o.Version,
		Major:        o.Major,
		Minor:        o.Minor,
		Patch:        o.Patch,
		Platform:     o.Platform,
		PlatformLike: o.PlatformLike,
	}
}

func (o OSData) GetComparableData() ComparableData {
	return o.GetData()
}

func (t TimeData) GetID() string {
	return t.ID
}

func (t TimeData) GetKey() any {
	return t.Timezone
}

func (t TimeData) GetData() ComparableData {
	return TimeData{
		Datetime: t.Datetime,
		Timezone: t.Timezone,
		Uptime:   t.Uptime,
	}
}

func (t TimeData) GetComparableData() ComparableData {
	return comparableTimeData{TimeData: t}
}

func (t TimeData) sameSample(other TimeData) bool {
	boot, valid := t.bootTime()
	otherBoot, otherValid := other.bootTime()
	return valid && otherValid && t.Timezone == other.Timezone && t.Uptime == other.Uptime && boot.Equal(otherBoot)
}

func (t TimeData) bootTime() (time.Time, bool) {
	capturedAt, err := time.Parse(time.RFC3339, t.Datetime)
	if err != nil {
		return time.Time{}, false
	}
	// Check that subtraction stays in the server's datetime range before converting uptime to int64.
	secondsSinceYearOne := capturedAt.Unix() - time.Time{}.Unix()
	if secondsSinceYearOne < 0 || t.Uptime > uint64(secondsSinceYearOne) {
		return time.Time{}, false
	}
	return time.Unix(capturedAt.Unix()-int64(t.Uptime), int64(capturedAt.Nanosecond())), true
}

type comparableTimeData struct{ TimeData }

// Equal gives go-cmp the time-specific comparison without changing the payload.
func (t comparableTimeData) Equal(other comparableTimeData) bool {
	boot, valid := t.bootTime()
	otherBoot, otherValid := other.bootTime()
	return valid && otherValid && t.Timezone == other.Timezone && boot.Sub(otherBoot).Abs() <= bootTimeTolerance
}

func (u UserData) GetID() string {
	return u.ID
}

func (u UserData) GetKey() any {
	return u.Username
}

func (u UserData) GetData() ComparableData {
	return UserData{
		Username:         u.Username,
		UID:              u.UID,
		GID:              u.GID,
		Directory:        u.Directory,
		Shell:            u.Shell,
		ShadowExpireDate: u.ShadowExpireDate,
		ValidShells:      u.ValidShells,
	}
}

// GetComparableData excludes ValidShells, which the server does not store.
// The users syncer re-sends every user while the shell list is readable.
func (u UserData) GetComparableData() ComparableData {
	return UserData{
		Username:         u.Username,
		UID:              u.UID,
		GID:              u.GID,
		Directory:        u.Directory,
		Shell:            u.Shell,
		ShadowExpireDate: u.ShadowExpireDate,
		// ValidShells excluded - server doesn't store this field
	}
}

func (g GroupData) GetID() string {
	return g.ID
}

func (g GroupData) GetKey() any {
	return g.GID
}

func (g GroupData) GetData() ComparableData {
	return GroupData{
		GID:       g.GID,
		GroupName: g.GroupName,
	}
}

func (g GroupData) GetComparableData() ComparableData {
	return g.GetData()
}

func (i Interface) GetID() string {
	return i.ID
}

func (i Interface) GetKey() any {
	return i.Name
}

func (i Interface) GetData() ComparableData {
	return Interface{
		Name:      i.Name,
		Mac:       i.Mac,
		Type:      i.Type,
		Flags:     i.Flags,
		MTU:       i.MTU,
		LinkSpeed: i.LinkSpeed,
	}
}

func (i Interface) GetComparableData() ComparableData {
	return i.GetData()
}

func (a Address) GetID() string {
	return a.ID
}

func (a Address) GetKey() any {
	return a.Address
}

func (a Address) GetData() ComparableData {
	return Address{
		Address:       a.Address,
		Broadcast:     a.Broadcast,
		InterfaceName: a.InterfaceName,
		Mask:          a.Mask,
	}
}

func (a Address) GetComparableData() ComparableData {
	return a.GetData()
}

func (d Disk) GetID() string {
	return d.ID
}

func (d Disk) GetKey() any {
	return d.Name
}

func (d Disk) GetData() ComparableData {
	return Disk{
		Name:         d.Name,
		SerialNumber: d.SerialNumber,
		Label:        d.Label,
	}
}

func (d Disk) GetComparableData() ComparableData {
	return d.GetData()
}

func (p Partition) GetID() string {
	return p.ID
}

func (p Partition) GetKey() any {
	return p.Name
}

func (p Partition) GetData() ComparableData {
	return Partition{
		Name:        p.Name,
		MountPoints: p.MountPoints,
		DiskName:    p.DiskName,
		Fstype:      p.Fstype,
		IsVirtual:   p.IsVirtual,
	}
}

func (p Partition) GetComparableData() ComparableData {
	return p.GetData()
}
