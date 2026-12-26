//go:build !windows && !darwin

package transferio

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// createUnlinked creates a file only its descriptor can reach, so nothing is
// left behind however the process ends.
func createUnlinked(parent, name string) (*os.File, error) {
	dir, err := OpenDirectoryForLookup(parent, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: parent, Err: err}
	}
	defer func() { _ = unix.Close(dir) }()
	return createUnlinkedIn(dir, name, filepath.Join(parent, name))
}
