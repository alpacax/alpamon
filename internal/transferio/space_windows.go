package transferio

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fileSupportsBlockRefcounting = 0x08000000 // FILE_SUPPORTS_BLOCK_REFCOUNTING
	fileFsFullSizeInformation    = 7          // FileFsFullSizeInformation

	// notRewrittenInPlace marks files whose blocks are not simply written over.
	notRewrittenInPlace = windows.FILE_ATTRIBUTE_SPARSE_FILE | windows.FILE_ATTRIBUTE_COMPRESSED |
		windows.FILE_ATTRIBUTE_REPARSE_POINT | windows.FILE_ATTRIBUTE_INTEGRITY_STREAM |
		windows.FILE_ATTRIBUTE_OFFLINE | windows.FILE_ATTRIBUTE_RECALL_ON_OPEN | windows.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)

var queryVolumeInformation = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryVolumeInformationFile")

// fileStandardInfo is FILE_STANDARD_INFO.
type fileStandardInfo struct {
	AllocationSize, EndOfFile int64
	NumberOfLinks             uint32
	DeletePending, Directory  bool
}

// volumeSize is FILE_FS_FULL_SIZE_INFORMATION.
type volumeSize struct {
	Total, CallerAvailable, Available int64
	SectorsPerUnit, BytesPerSector    uint32
}

// AvailableSpace returns the bytes the caller can still write to dir's volume.
func AvailableSpace(dir string) (uint64, error) {
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var free uint64
	err = windows.GetDiskFreeSpaceEx(path, &free, nil, nil)
	return free, err
}

// WritableSpace is AvailableSpace for a transfer in parts.
func WritableSpace(dir string) (uint64, error) { return AvailableSpace(dir) }

// CheckReplaceSpace fails unless size bytes can be written over the file. It
// asks the file's own volume, which its path need not name.
func CheckReplaceSpace(file *os.File, size int64) error {
	growth, err := replaceGrowth(file, size)
	if err != nil {
		return fmt.Errorf("check free space for %s: %w", file.Name(), err)
	}
	return CheckFileSpace(file, growth)
}

// CheckStagedReplaceSpace fails unless size bytes fit in staged and, while they
// are still there, over the file as well.
func CheckStagedReplaceSpace(file, staged *os.File, size int64) error {
	if err := CheckReplaceSpace(file, size); err != nil {
		return err
	}
	var from, to windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(staged.Fd()), &from); err != nil {
		return err
	}
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &to); err != nil {
		return err
	}
	needed := size
	if from.VolumeSerialNumber == to.VolumeSerialNumber {
		growth, err := replaceGrowth(file, size)
		if err != nil {
			return err
		}
		needed += growth
	}
	return CheckFileSpace(staged, needed)
}

// replaceGrowth returns how many bytes the file's volume must still have when
// size bytes are written over the file. Where writing over a block may take a
// new one, the file's own blocks count for nothing.
func replaceGrowth(file *os.File, size int64) (int64, error) {
	handle := windows.Handle(file.Fd())
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return 0, err
	}
	var features uint32
	if err := windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, &features, nil, 0); err != nil {
		return 0, err
	}
	if info.FileAttributes&notRewrittenInPlace != 0 || features&fileSupportsBlockRefcounting != 0 {
		return size, nil
	}
	var standard fileStandardInfo
	if err := windows.GetFileInformationByHandleEx(handle, windows.FileStandardInfo, (*byte)(unsafe.Pointer(&standard)), uint32(unsafe.Sizeof(standard))); err != nil {
		return 0, err
	}
	return max(0, size-standard.AllocationSize), nil
}

// CheckFileSpace fails unless the volume of an open file has room for size more
// bytes.
func CheckFileSpace(file *os.File, size int64) error {
	var status windows.IO_STATUS_BLOCK
	var volume volumeSize
	result, _, _ := queryVolumeInformation.Call(file.Fd(), uintptr(unsafe.Pointer(&status)), uintptr(unsafe.Pointer(&volume)), unsafe.Sizeof(volume), fileFsFullSizeInformation)
	if code := windows.NTStatus(result); code != windows.STATUS_SUCCESS {
		return fmt.Errorf("check free space for %s: %w", file.Name(), code)
	}
	free := uint64(volume.CallerAvailable) * uint64(volume.SectorsPerUnit) * uint64(volume.BytesPerSector)
	return compareSpace(filepath.Dir(file.Name()), size, free)
}
