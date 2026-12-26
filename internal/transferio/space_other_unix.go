//go:build !windows && !linux && !darwin

package transferio

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func blockSize(volume unix.Statfs_t) uint64 { return uint64(volume.Bsize) }

func rewritesInPlace(*os.File, unix.Statfs_t) bool { return false }

func preallocate(*os.File, int64, int64) error { return errors.ErrUnsupported }
