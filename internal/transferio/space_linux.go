package transferio

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	fiemapRequest = 0xc020660b // FS_IOC_FIEMAP
	fiemapLast    = 0x1
	fiemapShared  = 0x2000
)

type fiemapExtent struct {
	logical, physical, length uint64
	_                         [2]uint64
	flags                     uint32
	_                         [3]uint32
}

type fiemap struct {
	start, length           uint64
	flags, mapped, count, _ uint32
	extents                 [64]fiemapExtent
}

func blockSize(volume unix.Statfs_t) uint64 {
	// Bavail counts fragments, which some FUSE filesystems make smaller than a block.
	if volume.Frsize > 0 {
		return uint64(volume.Frsize)
	}
	return uint64(volume.Bsize)
}

// rewritesInPlace reports whether the volume is known to put new content into
// the blocks the file already has.
func rewritesInPlace(file *os.File, volume unix.Statfs_t) bool {
	switch uint32(volume.Type) {
	case unix.EXT4_SUPER_MAGIC, unix.TMPFS_MAGIC: // ext2 and ext3 share ext4's number
		return true
	case unix.XFS_SUPER_MAGIC:
		return !sharesBlocks(file)
	}
	return false
}

// sharesBlocks reports whether another file, such as a reflink copy, uses any
// of the file's blocks, or whether that cannot be told.
func sharesBlocks(file *os.File) bool {
	for start := uint64(0); ; {
		request := fiemap{start: start, length: ^uint64(0) - start}
		request.count = uint32(len(request.extents))
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, file.Fd(), fiemapRequest, uintptr(unsafe.Pointer(&request)))
		runtime.KeepAlive(file)
		if errno != 0 {
			return true
		}
		if request.mapped == 0 {
			return false
		}
		for _, extent := range request.extents[:min(request.mapped, request.count)] {
			if extent.flags&fiemapShared != 0 {
				return true
			}
			if extent.flags&fiemapLast != 0 {
				return false
			}
			start = extent.logical + extent.length
		}
	}
}

func preallocate(file *os.File, offset, length int64) error {
	return unix.Fallocate(int(file.Fd()), unix.FALLOC_FL_KEEP_SIZE, offset, length)
}
