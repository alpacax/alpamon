package transferio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

const defaultDirectoryACL = "system.posix_acl_default"

// CreationMode reads the default POSIX ACL when it supplies the creation mode
// in place of the umask.
func CreationMode(dir int, requested, fallback os.FileMode) (os.FileMode, error) {
	size, err := readDefaultACL(dir, nil)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) {
		return fallback, nil
	}
	if err != nil {
		return 0, err
	}
	raw := make([]byte, size)
	size, err = readDefaultACL(dir, raw)
	if err != nil {
		return 0, err
	}
	// Linux POSIX ACL xattrs have a version word and eight-byte entries.
	if size < 4 || (size-4)%8 != 0 || binary.LittleEndian.Uint32(raw) != 2 {
		return 0, fmt.Errorf("invalid default directory ACL")
	}
	var owner, group, other os.FileMode
	var masked bool
	for offset := 4; offset < size; offset += 8 {
		entry := raw[offset : offset+8]
		mode := os.FileMode(binary.LittleEndian.Uint16(entry[2:4]))
		switch binary.LittleEndian.Uint16(entry[:2]) {
		case 1: // owner
			owner = mode
		case 4: // owning group
			if !masked {
				group = mode
			}
		case 16: // mask replaces the group bits when present
			group, masked = mode, true
		case 32: // other
			other = mode
		}
	}
	return ((owner << 6) | (group << 3) | other) & requested, nil
}

// OpenDirectoryForLookup pins a directory without requiring list permission.
func OpenDirectoryForLookup(path string, flags int) (int, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|flags, 0)
	if !errors.Is(err, unix.EACCES) {
		return fd, err
	}
	return unix.Open(path, unix.O_PATH|unix.O_CLOEXEC|unix.O_DIRECTORY|flags, 0)
}

func readDefaultACL(dir int, buffer []byte) (int, error) {
	size, err := unix.Fgetxattr(dir, defaultDirectoryACL, buffer)
	if errors.Is(err, unix.EBADF) {
		// fgetxattr does not accept an O_PATH descriptor.
		return unix.Getxattr("/proc/self/fd/"+strconv.Itoa(dir), defaultDirectoryACL, buffer)
	}
	return size, err
}

// Linux masks all inherited named user and group entries on creation with 0600.
func checkStagingACL(*os.File) error { return nil }

func copyDestinationACL(temporary, existing *os.File) error {
	const accessACL = "system.posix_acl_access"
	from, to := int(existing.Fd()), int(temporary.Fd())
	size, err := unix.Fgetxattr(from, accessACL, nil)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) {
		err := unix.Fremovexattr(to, accessACL)
		if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) {
			return nil
		}
		return err
	}
	if err != nil {
		return err
	}
	acl := make([]byte, size)
	size, err = unix.Fgetxattr(from, accessACL, acl)
	if err != nil {
		return err
	}
	return unix.Fsetxattr(to, accessACL, acl[:size], 0)
}
