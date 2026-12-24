package identity

import (
	"os"

	"golang.org/x/sys/unix"
)

// readFileMark returns the inode number of file and when it was made. The device
// number is not part of it: a container gets a new one at each start.
func readFileMark(file *os.File) (inode uint64, seconds, nanoseconds int64, err error) {
	var stat unix.Statx_t
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_INO|unix.STATX_BTIME, &stat); err != nil {
		return 0, 0, 0, err
	}
	if stat.Mask&unix.STATX_BTIME != 0 {
		seconds, nanoseconds = stat.Btime.Sec, int64(stat.Btime.Nsec)
	}
	return stat.Ino, seconds, nanoseconds, nil
}
