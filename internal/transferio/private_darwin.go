package transferio

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// createUnlinked creates a file only its descriptor can reach, so nothing is
// left behind however the process ends.
//
// Mode 0600 does not keep out the people an access control list of the parent
// lets in, because a new file inherits it. The file is therefore created in a
// directory of its own that has lost the inherited list.
func createUnlinked(parent, name string) (_ *os.File, err error) {
	dir, err := OpenDirectoryForLookup(parent, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: parent, Err: err}
	}
	defer func() { _ = unix.Close(dir) }()
	path := filepath.Join(parent, name)
	if err := unix.Mkdirat(dir, name, 0700); err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	defer func() {
		if removeErr := unix.Unlinkat(dir, name, unix.AT_REMOVEDIR); removeErr != nil {
			err = errors.Join(err, &os.PathError{Op: "remove", Path: path, Err: removeErr})
		}
	}()
	private, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = unix.Close(private) }()
	if err := removeACL(private); err != nil {
		return nil, fmt.Errorf("remove the access control list of %s: %w", path, err)
	}
	return createUnlinkedIn(private, name, path)
}

func removeACL(fd int) error {
	const (
		unchangedID = ^uint32(0) - 100 // KAUTH_UID_NONE and KAUTH_GID_NONE
		remove      = 1                // _FILESEC_REMOVE_ACL
	)
	_, _, errno := syscall.Syscall6(unix.SYS_FCHMOD_EXTENDED, uintptr(fd), uintptr(unchangedID), uintptr(unchangedID), 0700, remove, 0)
	if errno != 0 && !operationUnsupported(errno) {
		return errno
	}
	return nil
}
