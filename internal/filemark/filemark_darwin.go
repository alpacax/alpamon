package filemark

import (
	"os"

	"golang.org/x/sys/unix"
)

func stat(file *os.File) (inode uint64, seconds, nanoseconds int64, err error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return 0, 0, 0, err
	}
	return stat.Ino, stat.Btim.Sec, stat.Btim.Nsec, nil
}
