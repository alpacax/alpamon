package utils

import (
	"testing"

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
	tests := []struct {
		name, device, disk string
	}{
		{"scsi", "/dev/sda1", "sda"},
		{"nvme", "/dev/nvme0n1p1", "nvme0n1"},
		{"whole nvme disk", "/dev/nvme0n1", "nvme0n1"},
		{"mmc", "/dev/mmcblk0p1", "mmcblk0"},
		{"md raid", "/dev/md0p1", "md"},
		{"mac", "/dev/disk1s1", "disk1"},
		{"mac system snapshot", "/dev/disk3s1s1", "disk3"},
		{"device mapper", "/dev/dm-0", "dm-0"},
		{"unresolved device mapper", "/dev/mapper/vg-root", "mapper"},
		{"named md raid", "/dev/md/data", "md"},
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
