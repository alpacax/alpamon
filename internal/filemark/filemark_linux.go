package filemark

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// statx is replaced in tests.
var statx = unix.Statx

func stat(file *os.File) (inode uint64, seconds, nanoseconds int64, err error) {
	var extended unix.Statx_t
	err = statx(int(file.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_INO|unix.STATX_BTIME, &extended)
	// Linux before 4.11 has no statx, and some container runtimes refuse it.
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		var basic unix.Stat_t
		err = unix.Fstat(int(file.Fd()), &basic)
		return basic.Ino, 0, 0, err
	}
	if err != nil {
		return 0, 0, 0, err
	}
	if extended.Mask&unix.STATX_BTIME != 0 {
		seconds, nanoseconds = extended.Btime.Sec, int64(extended.Btime.Nsec)
	}
	return extended.Ino, seconds, nanoseconds, nil
}
