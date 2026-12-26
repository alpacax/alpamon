package transferio

import (
	"os"

	"golang.org/x/sys/unix"
)

func blockSize(volume unix.Statfs_t) uint64 { return uint64(volume.Bsize) }

// rewritesInPlace reports whether the volume is known to put new content into
// the blocks the file already has. APFS copies on write.
func rewritesInPlace(_ *os.File, volume unix.Statfs_t) bool {
	return unix.ByteSliceToString(volume.Fstypename[:]) == "hfs"
}

func preallocate(file *os.File, _, length int64) error {
	return unix.FcntlFstore(file.Fd(), unix.F_PREALLOCATE, &unix.Fstore_t{
		Flags: unix.F_ALLOCATEALL, Posmode: unix.F_PEOFPOSMODE, Length: length,
	})
}
