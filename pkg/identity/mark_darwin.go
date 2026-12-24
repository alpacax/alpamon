package identity

import (
	"os"

	"golang.org/x/sys/unix"
)

// readFileMark returns the inode number of file and when it was made.
func readFileMark(file *os.File) (inode uint64, seconds, nanoseconds int64, err error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return 0, 0, 0, err
	}
	return stat.Ino, stat.Btim.Sec, stat.Btim.Nsec, nil
}
