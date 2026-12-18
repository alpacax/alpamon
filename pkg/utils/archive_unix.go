//go:build !windows

package utils

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"golang.org/x/sys/unix"
)

// symlinkUnsupported reports whether os.Symlink failed because the host makes no
// links at all. Nothing on Unix says only that: EPERM covers a filesystem without
// link support and a plain permission denial alike.
func symlinkUnsupported(error) bool { return false }

// noFollow makes an open refuse a link sitting at the final path component:
// createFile so an entry is not written through one, OpenIfZip so the extract
// source is the file that was checked. It covers that component only.
const noFollow = syscall.O_NOFOLLOW

// chmodDir opens the entry relative to its parent and applies the mode to the
// open directory.
func chmodDir(path string, mode os.FileMode, useDefault bool) error {
	parent, err := transferio.OpenDirectoryForLookup(filepath.Dir(path), unix.O_NOFOLLOW)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(parent) }()
	dir, err := unix.Openat(parent, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dir) }()
	if useDefault {
		mode, err = transferio.CreationMode(dir, 0755, mode)
		if err != nil {
			return err
		}
	}
	return unix.Fchmod(dir, uint32(mode.Perm()))
}

// Read the inherited umask in a separate process so concurrent extractions
// never change the agent's mask.
func defaultExtractionMode(ctx context.Context) (os.FileMode, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "umask")
	cmd.Env = []string{}
	output, err := cmd.Output()
	if err != nil {
		return 0, err
	}
	mask, err := strconv.ParseUint(strings.TrimSpace(string(output)), 8, 32)
	return 0755 &^ os.FileMode(mask), err
}

func availableZipSpace(dir string) (uint64, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(dir, &stat); err != nil {
		return 0, err
	}
	return uint64(stat.Bavail) * uint64(stat.Bsize), nil
}
