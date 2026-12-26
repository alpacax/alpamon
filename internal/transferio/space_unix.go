//go:build !windows

package transferio

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// AvailableSpace returns the bytes the caller can still write to dir's volume.
func AvailableSpace(dir string) (uint64, error) {
	var volume unix.Statfs_t
	if err := unix.Statfs(dir, &volume); err != nil {
		return 0, err
	}
	return statfsAvailable(volume), nil
}

func statfsAvailable(volume unix.Statfs_t) uint64 {
	return uint64(volume.Bavail) * blockSize(volume)
}

// replaceGrowth returns how many bytes the file's volume must still have when
// size bytes are written over the file. Where writing over a block may take a
// new one, the file's own blocks count for nothing.
func replaceGrowth(file *os.File, volume unix.Statfs_t, size int64) (int64, error) {
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	allocated := info.Sys().(*syscall.Stat_t).Blocks * 512
	if allocated < info.Size() || !rewritesInPlace(file, volume) {
		return size, nil
	}
	return max(0, size-allocated), nil
}

// checkReplaceSpace fails unless size bytes can be written over the file.
func checkReplaceSpace(file *os.File, size int64) error {
	var volume unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &volume); err != nil {
		return fmt.Errorf("check free space for %s: %w", file.Name(), err)
	}
	growth, err := replaceGrowth(file, volume, size)
	if err != nil {
		return err
	}
	return compareSpace(filepath.Dir(file.Name()), growth, statfsAvailable(volume))
}

// checkStagedReplaceSpace fails unless size bytes fit in staged and, while they
// are still there, over the file as well.
func checkStagedReplaceSpace(file, staged *os.File, size int64) error {
	if err := checkReplaceSpace(file, size); err != nil {
		return err
	}
	var from, to unix.Stat_t
	var volume unix.Statfs_t
	if err := errors.Join(unix.Fstat(int(staged.Fd()), &from), unix.Fstat(int(file.Fd()), &to), unix.Fstatfs(int(file.Fd()), &volume)); err != nil {
		return err
	}
	needed := size
	if from.Dev == to.Dev {
		growth, err := replaceGrowth(file, volume, size)
		if err != nil {
			return err
		}
		needed += growth
	}
	return CheckSpace(filepath.Dir(staged.Name()), needed)
}

// reserveGrowth takes the space the file grows by before anything is written
// over it, so that neither a quota nor another program can stop the write
// halfway. A filesystem that cannot reserve space is left to checkReplaceSpace.
func reserveGrowth(file *os.File, size int64) error {
	info, err := file.Stat()
	if err != nil || size <= info.Size() {
		return err
	}
	err = preallocate(file, info.Size(), size-info.Size())
	if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) {
		// Gives back what was reserved before the space ran out.
		return errors.Join(fmt.Errorf("reserve space for %s: %w", file.Name(), err), file.Truncate(info.Size()))
	}
	return nil
}
