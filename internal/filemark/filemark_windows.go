package filemark

import (
	"os"

	"golang.org/x/sys/windows"
)

// stat returns the index of file on its volume instead of an inode number.
func stat(file *os.File) (inode uint64, seconds, nanoseconds int64, err error) {
	var attributes windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &attributes); err != nil {
		return 0, 0, 0, err
	}
	made := attributes.CreationTime.Nanoseconds()
	return uint64(attributes.FileIndexHigh)<<32 | uint64(attributes.FileIndexLow), made / 1e9, made % 1e9, nil
}
