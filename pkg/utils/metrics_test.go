package utils

import (
	"os"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/net"
	"github.com/stretchr/testify/assert"
)

func TestIsVirtualFileSystem(t *testing.T) {
	tests := []struct {
		name       string
		device     string
		fstype     string
		mountPoint string
		virtual    bool
	}{
		// Linux virtual filesystems
		{"proc", "", "proc", "/proc", true},
		{"sysfs", "", "sysfs", "/sys", true},
		{"tmpfs", "", "tmpfs", "/run/user/1000", true},
		{"devtmpfs", "", "devtmpfs", "/dev", true},
		{"cgroup2", "", "cgroup2", "/sys/fs/cgroup", true},
		{"loop device", "/dev/loop0", "ext4", "/mnt/snap", true},
		{"run submount", "", "ext4", "/run/media", true},
		{"dev submount", "", "ext4", "/dev/shm", true},
		// macOS virtual mount points
		{"system volume", "", "apfs", "/System", true},
		{"recovery", "", "apfs", "/Volumes/Recovery", true},
		{"swap", "", "apfs", "/private/var/vm", true},
		// Real filesystems
		{"root ext4", "/dev/sda1", "ext4", "/", false},
		{"home ext4", "/dev/sda2", "ext4", "/home", false},
		{"apfs root", "/dev/disk1s1", "apfs", "/", false},
		{"apfs data", "/dev/disk1s2", "apfs", "/System/Volumes/Data", true},
		// macOS real FS types
		{"nullfs virtual", "", "nullfs", "/some/mount", true},
		{"volfs virtual", "", "volfs", "/some/mount", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsVirtualFileSystem(tt.device, tt.fstype, tt.mountPoint)
			assert.Equal(t, tt.virtual, got, "IsVirtualFileSystem(%q, %q, %q)", tt.device, tt.fstype, tt.mountPoint)
		})
	}
}

func TestIsVirtualDisk(t *testing.T) {
	tests := []struct {
		name    string
		disk    string
		virtual bool
	}{
		{"loop", "loop0", true},
		{"ram", "ram0", true},
		{"zram", "zram0", true},
		{"sda", "sda", false},
		{"nvme", "nvme0n1", false},
		{"disk0", "disk0", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsVirtualDisk(tt.disk)
			assert.Equal(t, tt.virtual, got, "IsVirtualDisk(%q)", tt.disk)
		})
	}
}

func TestGetDiskBaseName(t *testing.T) {
	tests := []struct {
		name     string
		disk     string
		baseName string
	}{
		{"nvme partition", "nvme0n1p1", "nvme0n1"},
		{"nvme disk", "nvme0n1", "nvme0n1"},
		{"scsi disk", "sda", "sda"},
		{"scsi partition", "sda1", "sda"},
		{"mac disk", "disk0", "disk0"},
		{"mac partition", "disk0s1", "disk0"},
		{"mmc disk", "mmcblk0", "mmcblk0"},
		{"mmc partition", "mmcblk0p1", "mmcblk0"},
		{"lvm", "dm-0", "dm-0"},
		{"md raid", "md0", "md0"},
		{"second md raid", "md1", "md1"},
		{"md raid with a high number", "md127", "md127"},
		{"md raid partition", "md0p1", "md0"},
		{"md raid partition with high numbers", "md127p12", "md127"},
		{"partitionable md raid", "md_d0", "md_d0"},
		{"partitionable md raid partition", "md_d0p1", "md_d0"},
		{"md raid with a kernel name", "md_home", "md_home"},
		{"virtio disk", "vda", "vda"},
		{"virtio partition", "vda1", "vda"},
		{"xen disk", "xvda", "xvda"},
		{"xen partition", "xvda1", "xvda"},
		{"ide partition", "hda1", "hda"},
		{"loop", "loop0", "loop"},
		{"mac snapshot", "disk3s1s1", "disk3"},
		{"two-digit nvme partition", "nvme10n1p12", "nvme10n1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GetDiskBaseName(tt.disk)
			assert.Equal(t, tt.baseName, got, "GetDiskBaseName(%q)", tt.disk)
		})
	}
}

// A partition links to its disk only when both reports use the same name.
func TestParseDiskName(t *testing.T) {
	original := evalSymlinks
	t.Cleanup(func() { evalSymlinks = original })
	evalSymlinks = func(string) (string, error) { return "", os.ErrNotExist } // whatever arrays this host has

	tests := []struct {
		name, device, disk string
	}{
		{"scsi", "/dev/sda1", "sda"},
		{"nvme", "/dev/nvme0n1p1", "nvme0n1"},
		{"whole nvme disk", "/dev/nvme0n1", "nvme0n1"},
		{"mmc", "/dev/mmcblk0p1", "mmcblk0"},
		{"md raid", "/dev/md0", "md0"},
		{"md raid partition", "/dev/md0p1", "md0"},
		{"partitionable md raid", "/dev/md_d0", "md_d0"},
		{"partitionable md raid partition", "/dev/md_d0p1", "md_d0"},
		{"virtio", "/dev/vda1", "vda"},
		{"xen", "/dev/xvda1", "xvda"},
		{"loop partition", "/dev/loop0p1", "loop"},
		{"mac", "/dev/disk1s1", "disk1"},
		{"mac system snapshot", "/dev/disk3s1s1", "disk3"},
		{"device mapper", "/dev/dm-0", "dm-0"},
		{"unresolved device mapper", "/dev/mapper/vg-root", "mapper"},
		{"named md raid", "/dev/md/data", "md/data"},
		{"windows drive", "C:", "C"},
		{"network share", "nas:/export", "nas"},
		{"network share by address", "192.168.1.5:/export", "192.168.1.5:/export"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.disk, ParseDiskName(tt.device), "ParseDiskName(%q)", tt.device)
		})
	}
}

// /dev/md/<name> is a link to the numbered device, the name the disk list uses.
func TestParseDiskNameResolvesNamedRAID(t *testing.T) {
	links := map[string]string{"/dev/md/data": "/dev/md127", "/dev/md/data1": "/dev/md127p1"}
	original := evalSymlinks
	t.Cleanup(func() { evalSymlinks = original })
	evalSymlinks = func(path string) (string, error) {
		target, ok := links[path]
		if !ok {
			return "", os.ErrNotExist
		}
		return target, nil
	}

	assert.Equal(t, "md127", ParseDiskName("/dev/md/data"))
	assert.Equal(t, "md127", ParseDiskName("/dev/md/data1"))
	assert.Equal(t, "md/gone", ParseDiskName("/dev/md/gone"), "an unresolved link names no disk")
}

func TestCalculateRates(t *testing.T) {
	tests := []struct {
		name            string
		lastIn, lastOut uint64
		in, out         uint64
		wantIn, wantOut float64
	}{
		{"both advance", 1000, 2000, 3000, 6000, 1000, 2000},
		{"unchanged", 1000, 2000, 1000, 2000, 0, 0},
		{"both reset", 5000, 6000, 100, 200, 0, 0},
		{"only the first resets", 5000, 2000, 100, 6000, 0, 2000},
		{"only the second resets", 1000, 6000, 3000, 200, 1000, 0},
	}

	const interval = 2 * time.Second
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lastNet := net.IOCountersStat{
				BytesRecv: tt.lastIn, BytesSent: tt.lastOut,
				PacketsRecv: 10 * tt.lastIn, PacketsSent: 10 * tt.lastOut,
			}
			currentNet := net.IOCountersStat{
				BytesRecv: tt.in, BytesSent: tt.out,
				PacketsRecv: 10 * tt.in, PacketsSent: 10 * tt.out,
			}

			inputBps, outputBps := CalculateNetworkBps(currentNet, lastNet, interval)
			assert.Equal(t, tt.wantIn*8, inputBps, "input bits per second")
			assert.Equal(t, tt.wantOut*8, outputBps, "output bits per second")

			inputPps, outputPps := CalculateNetworkPps(currentNet, lastNet, interval)
			assert.Equal(t, tt.wantIn*10, inputPps, "input packets per second")
			assert.Equal(t, tt.wantOut*10, outputPps, "output packets per second")

			readBps, writeBps := CalculateDiskIOBps(
				disk.IOCountersStat{ReadBytes: tt.in, WriteBytes: tt.out},
				disk.IOCountersStat{ReadBytes: tt.lastIn, WriteBytes: tt.lastOut},
				interval)
			assert.Equal(t, tt.wantIn, readBps, "read bytes per second")
			assert.Equal(t, tt.wantOut, writeBps, "write bytes per second")
		})
	}
}
