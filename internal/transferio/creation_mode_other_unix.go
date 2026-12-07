//go:build !linux && !windows

package transferio

import (
	"os"

	"golang.org/x/sys/unix"
)

func CreationMode(_ int, _ os.FileMode, fallback os.FileMode) (os.FileMode, error) {
	return fallback, nil
}

// OpenDirectoryForLookup pins the directory used by the relative operations.
func OpenDirectoryForLookup(path string, flags int) (int, error) {
	return unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|flags, 0)
}
