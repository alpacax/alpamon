//go:build !windows

package runner

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

const tunnelSocketDirName = "tunnels"

func ensureTunnelSocketDir(runDir string, daemon *syscall.Credential) (*os.File, error) {
	if err := os.Mkdir(runDir, 0750); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("failed to create runtime directory: %w", err)
	}
	parent, err := unix.Open(runDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open runtime directory: %w", err)
	}
	defer func() { _ = unix.Close(parent) }()

	var st unix.Stat_t
	if err := unix.Fstat(parent, &st); err != nil {
		return nil, fmt.Errorf("failed to stat runtime directory: %w", err)
	}
	euid := uint32(os.Geteuid())
	if st.Uid != euid || st.Mode&0022 != 0 {
		return nil, fmt.Errorf("runtime directory must be owned by the agent and writable only by its owner")
	}

	if err := unix.Mkdirat(parent, tunnelSocketDirName, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, fmt.Errorf("failed to create tunnel socket directory: %w", err)
	}
	allowed, owner := tunnelSocketDirPolicy(daemon, euid)
	fd, err := openTunnelSocketDir(parent, tunnelSocketDirName, owner, allowed...)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(runDir, tunnelSocketDirName)), nil
}

// tunnelSocketDirPolicy returns the owners a pre-existing tunnel socket dir may have
// and the owner to give it; a nil owner keeps the dir's current one.
func tunnelSocketDirPolicy(daemon *syscall.Credential, euid uint32) (allowed []uint32, owner *syscall.Credential) {
	if daemon != nil {
		return []uint32{0, daemon.Uid}, daemon
	}
	return []uint32{euid}, nil
}

// credentialIDs converts cred's uid and gid for chown; macOS nobody (4294967294) fits only a 64-bit int.
func credentialIDs(cred *syscall.Credential) (int, int, error) {
	uid, gid := uint64(cred.Uid), uint64(cred.Gid)
	if uid > math.MaxInt || gid > math.MaxInt {
		return 0, 0, fmt.Errorf("uid/gid exceeds int range: uid=%d, gid=%d", uid, gid)
	}
	return int(uid), int(gid), nil
}

func openTunnelSocketDir(parent int, name string, owner *syscall.Credential, allowedOwners ...uint32) (int, error) {
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, fmt.Errorf("refusing symlink at %s", name)
		}
		if errors.Is(err, unix.ENOTDIR) {
			var st unix.Stat_t
			if statErr := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW); statErr == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				return -1, fmt.Errorf("refusing symlink at %s", name)
			}
			return -1, fmt.Errorf("%s is not a directory", name)
		}
		return -1, fmt.Errorf("failed to open tunnel socket directory: %w", err)
	}
	if err := secureTunnelSocketDirFD(fd, name, owner, allowedOwners); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func secureTunnelSocketDirFD(fd int, name string, owner *syscall.Credential, allowedOwners []uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("failed to stat tunnel socket directory: %w", err)
	}
	if !slices.Contains(allowedOwners, st.Uid) {
		return fmt.Errorf("%s is owned by uid %d, which is not allowed", name, st.Uid)
	}
	if err := unix.Fchmod(fd, 0700); err != nil {
		return fmt.Errorf("failed to restrict tunnel socket directory: %w", err)
	}
	if owner != nil {
		uid, gid, err := credentialIDs(owner)
		if err != nil {
			return err
		}
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return fmt.Errorf("failed to chown tunnel socket directory: %w", err)
		}
	}
	return nil
}
