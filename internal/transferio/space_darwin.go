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

// preallocate can only take space behind the end of the file.
func preallocate(file *os.File, from, to int64) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	length := to - max(from, info.Size())
	if length <= 0 {
		return nil
	}
	return unix.FcntlFstore(file.Fd(), unix.F_PREALLOCATE, &unix.Fstore_t{
		Flags: unix.F_ALLOCATEALL, Posmode: unix.F_PEOFPOSMODE, Length: length,
	})
}
