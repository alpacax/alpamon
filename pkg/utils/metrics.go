package utils

import (
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/net"
)

var (
	virtualFileSystems = map[string]bool{
		"tmpfs":       true,
		"devtmpfs":    true,
		"proc":        true,
		"sysfs":       true,
		"cgroup":      true,
		"cgroup2":     true,
		"overlay":     true,
		"autofs":      true,
		"devfs":       true,
		"nullfs":      true,
		"volfs":       true,
		"securityfs":  true,
		"fusectl":     true,
		"hugetlbfs":   true,
		"debugfs":     true,
		"pstore":      true,
		"tracefs":     true,
		"devpts":      true,
		"mqueue":      true,
		"bpf":         true,
		"configfs":    true,
		"binfmt_misc": true,
	}
	virtualMountpoints = map[string]bool{
		"/sys":  true,
		"/proc": true,
		"/dev":  true,
	}
	virtualMountPointPattern = regexp.MustCompile("^/(sys|proc|run|dev/|System|Volumes/Recovery|private/var/vm)")
	loopFileSystemPrefix     = "/dev/loop"
	virtaulDiskPattern       = regexp.MustCompile(`^(loop|ram|fd|sr|zram)\d*$`)
	nvmeDiskPattern          = regexp.MustCompile(`^(nvme\d+n\d+)(p\d+)?$`)
	scsiDiskPattern          = regexp.MustCompile(`^([a-z]+)(\d+)?$`)
	mmcDiskPattern           = regexp.MustCompile(`^(mmcblk\d+)(p\d+)?$`)
	lvmDiskPattern           = regexp.MustCompile(`^(dm-\d+)$`)
	macDiskPattern           = regexp.MustCompile(`^(disk\d+)(s\d+)*$`)
	mdDiskPattern            = regexp.MustCompile(`^(md(?:_d)?\d+)(p\d+)?$`)
	numberedDiskPattern      = regexp.MustCompile(`^([a-z]+\d+)p\d+$`)
)

// counterDiff returns how much a counter grew since the last sample. A counter
// below its last value was reset, and how much it counted before that is
// unknown, so the sample counts as 0, like the first sample of a device.
func counterDiff(current, last uint64) float64 {
	if current < last {
		return 0
	}

	return float64(current - last)
}

func CalculateNetworkBps(current net.IOCountersStat, last net.IOCountersStat, interval time.Duration) (inputBps float64, outputBps float64) {
	if interval == 0 {
		return 0, 0
	}

	inputBytesDiff := counterDiff(current.BytesRecv, last.BytesRecv)
	outputBytesDiff := counterDiff(current.BytesSent, last.BytesSent)
	seconds := interval.Seconds()

	inputBps = (inputBytesDiff * 8) / seconds
	outputBps = (outputBytesDiff * 8) / seconds

	return inputBps, outputBps
}

func CalculateNetworkPps(current net.IOCountersStat, last net.IOCountersStat, interval time.Duration) (inputPps float64, outputPps float64) {
	if interval == 0 {
		return 0, 0
	}

	inputPktsDiff := counterDiff(current.PacketsRecv, last.PacketsRecv)
	outputPktsDiff := counterDiff(current.PacketsSent, last.PacketsSent)
	seconds := interval.Seconds()

	inputPps = inputPktsDiff / seconds
	outputPps = outputPktsDiff / seconds

	return inputPps, outputPps
}

func CalculateDiskIOBps(current disk.IOCountersStat, last disk.IOCountersStat, interval time.Duration) (readBps float64, writeBps float64) {
	if interval == 0 {
		return 0, 0
	}

	readBytesDiff := counterDiff(current.ReadBytes, last.ReadBytes)
	writeBytesDiff := counterDiff(current.WriteBytes, last.WriteBytes)
	seconds := interval.Seconds()

	readBps = readBytesDiff / seconds
	writeBps = writeBytesDiff / seconds

	return readBps, writeBps
}

func IsVirtualFileSystem(device string, fstype string, mountPoint string) bool {
	if strings.HasPrefix(device, loopFileSystemPrefix) {
		return true
	}

	if virtualMountPointPattern.MatchString(mountPoint) {
		return true
	}

	if virtualFileSystems[fstype] {
		return true
	}

	if virtualMountpoints[mountPoint] {
		return true
	}

	return false
}

func IsVirtualDisk(name string) bool {
	return virtaulDiskPattern.MatchString(name)
}

var evalSymlinks = filepath.EvalSymlinks // swapped by tests for a fixed set of links

// ParseDiskName returns the disk name for a partition's device, by the rules of GetDiskBaseName.
// A device that is not directly under /dev yields only its leading letters, if it has any.
func ParseDiskName(device string) string {
	if strings.HasPrefix(device, "/dev/md/") { // a link to the array's numbered device
		target, err := evalSymlinks(device)
		if err != nil {
			return strings.TrimPrefix(device, "/dev/") // names no disk, so not a wrong one
		}
		device = target
	}
	name, inDev := strings.CutPrefix(device, "/dev/")
	if inDev && !strings.Contains(name, "/") {
		if m := numberedDiskPattern.FindStringSubmatch(name); m != nil {
			name = m[1] // nbd0p1 is on nbd0, which GetDiskBaseName alone does not see
		}
		return GetDiskBaseName(name)
	}
	device = name

	re := regexp.MustCompile(`^[a-zA-Z]+`)
	if match := re.FindString(device); match != "" {
		return match
	}

	for i := len(device) - 1; i >= 0; i-- {
		if device[i] < '0' || device[i] > '9' {
			return device[:i+1]
		}
	}

	return device
}

// GetDiskBaseName returns the name of the disk that a device is, or is a partition of.
// A software RAID array keeps its number, because the number tells arrays apart.
func GetDiskBaseName(name string) string {
	if m := mdDiskPattern.FindStringSubmatch(name); m != nil {
		return m[1]
	}

	switch {
	case strings.HasPrefix(name, "nvme"):
		if m := nvmeDiskPattern.FindStringSubmatch(name); len(m) >= 2 {
			return m[1]
		}
	case strings.HasPrefix(name, "mmcb"):
		if m := mmcDiskPattern.FindStringSubmatch(name); len(m) >= 2 {
			return m[1]
		}
	case strings.HasPrefix(name, "disk"):
		if m := macDiskPattern.FindStringSubmatch(name); len(m) >= 2 {
			return m[1]
		}
	case strings.HasPrefix(name, "dm-"):
		if m := lvmDiskPattern.FindStringSubmatch(name); len(m) >= 2 {
			return m[1]
		}
	default:
		if m := scsiDiskPattern.FindStringSubmatch(name); len(m) >= 2 {
			return m[1]
		}
	}

	return name
}
