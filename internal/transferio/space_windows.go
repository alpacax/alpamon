package transferio

import "golang.org/x/sys/windows"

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
