//go:build !windows

package runner

import (
	"cmp"
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

// The user owns the home directory, so any path under it can be swapped for a
// symlink between a check and the use of the checked path. Everything below it
// is resolved one component at a time against a held directory fd, and every
// name handed to these helpers must be a single component: O_NOFOLLOW guards
// only the last one.

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// The home directory's own entry sits in a directory the user does not own, and
// admins do point home directories at another filesystem by symlink.
const homeDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC

// O_NONBLOCK keeps a FIFO from waiting for a writer; O_NOFOLLOW makes a symlink ELOOP;
// O_NOCTTY keeps a tty node from becoming the agent's controlling terminal.
const entryFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC

// A temp file only outlives writeFileAt if the process dies between the create
// and the rename, so the cut keeps a sweep off one another session is filling.
const staleTempAge = time.Hour

// A temp file is named for the file it will become, so a sweep can tell one
// from whatever else the user keeps in the directory.
const tempSuffix = ".tmp"

// code-server fills the user data dir on the user's behalf, and what lands
// there is theirs alone: User/History holds snapshots of every file they edit
// and User/globalStorage holds extension state. Nothing needs group or other.
const (
	userDataDirMode  = 0700
	userDataFileMode = 0600
)

func tempPrefix(name string) string { return "." + name + "." }

// fchownUnlessUnset leaves fd alone when uid is -1, as it is for an agent not running as root.
func fchownUnlessUnset(fd, uid, gid int) error {
	if uid == -1 {
		return nil
	}
	return unix.Fchown(fd, uid, gid)
}

// setupUserDataFiles creates dirName/User under homeDir and writes config.yaml and User/settings.json,
// refusing to traverse or write through symlinks. Unless uid is -1, it gives all four to uid:gid.
func setupUserDataFiles(ctx context.Context, homeDir, dirName string, configData, settingsData []byte, uid, gid int) error {
	home, err := openDir(homeDir, homeDirFlags)
	if err != nil {
		return err
	}
	defer func() { _ = home.Close() }()

	dataDir, err := mkdirOpenAt(home, dirName, uid, gid)
	if err != nil {
		return err
	}
	defer func() { _ = dataDir.Close() }()

	userDir, err := mkdirOpenAt(dataDir, userDataUserDir, uid, gid)
	if err != nil {
		return err
	}
	defer func() { _ = userDir.Close() }()

	sweepStaleTemps(ctx, dataDir, userDataConfigFile)
	sweepStaleTemps(ctx, userDir, userDataSettingsFile)

	if err := writeFileAt(dataDir, userDataConfigFile, configData, uid, gid); err != nil {
		return err
	}
	return writeFileAt(userDir, userDataSettingsFile, settingsData, uid, gid)
}

// openDir opens path as a directory fd. Under dirFlags the final component must
// not be a symlink; homeDirFlags drops that and is only for the home directory.
func openDir(path string, flags int) (*os.File, error) {
	fd, err := unix.Open(path, flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// mkdirOpenAt creates name under parent if missing and opens it. A symlink or
// regular file squatting on the name fails the open (ELOOP or ENOTDIR).
func mkdirOpenAt(parent *os.File, name string, uid, gid int) (*os.File, error) {
	path := filepath.Join(parent.Name(), name)
	if err := unix.Mkdirat(int(parent.Fd()), name, userDataDirMode); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	fd, err := unix.Openat(int(parent.Fd()), name, dirFlags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	// Also for a directory that was already there: mkdir under a umask, or an
	// earlier alpamon that made it 0755, would otherwise leave it open. Unlike
	// writeFileAt, which keeps the mode an admin set on a file, since what
	// code-server drops into these directories later is nobody else's to read.
	if err := unix.Fchmod(fd, userDataDirMode); err != nil {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "chmod", Path: path, Err: err}
	}
	if err := fchownUnlessUnset(fd, uid, gid); err != nil {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "chown", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// sweepStaleTemps removes the temp files a writeFileAt of name left behind by
// dying before its rename. Nothing else collects them, and failing here is not
// worth refusing to start the editor.
func sweepStaleTemps(ctx context.Context, parent *os.File, name string) {
	dirfd := int(parent.Fd())
	prefix, cutoff := tempPrefix(name), time.Now().Add(-staleTempAge)
	err := utils.EachName(ctx, parent, func(entry string) error {
		if !strings.HasPrefix(entry, prefix) || !strings.HasSuffix(entry, tempSuffix) {
			return nil
		}
		// Through an fd, so the age that decides the unlink is read off the entry
		// the name resolved to and not off whatever replaced it since.
		fd, err := unix.Openat(dirfd, entry, entryFlags, 0)
		if err != nil {
			return nil
		}
		f := os.NewFile(uintptr(fd), entry)
		info, err := f.Stat()
		_ = f.Close()
		if err != nil || !info.Mode().IsRegular() || info.ModTime().After(cutoff) {
			return nil
		}
		_ = unix.Unlinkat(dirfd, entry, 0)
		return nil
	})
	if err != nil {
		log.Debug().Err(err).Msgf("Stopped sweeping temp files under %s.", parent.Name())
	}
}

// writeFileAt replaces name under parent through a sibling temp file and
// renameat, so a running code-server watching settings.json reads the old file
// or the new one, never the empty window an O_TRUNC write opens.
func writeFileAt(parent *os.File, name string, data []byte, uid, gid int) error {
	dirfd := int(parent.Fd())
	path := filepath.Join(parent.Name(), name)

	// renameat replaces a symlink at name rather than following it, so this only
	// turns that silence into an error; nothing below depends on it still holding.
	mode := uint32(userDataFileMode)
	var st unix.Stat_t
	switch err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case errors.Is(err, unix.ENOENT):
	case err != nil:
		return &os.PathError{Op: "stat", Path: path, Err: err}
	case st.Mode&unix.S_IFMT == unix.S_IFLNK:
		return &os.PathError{Op: "open", Path: path, Err: unix.ELOOP}
	case st.Mode&unix.S_IFMT == unix.S_IFREG:
		// An admin who tightened settings.json keeps that on the next start.
		mode = uint32(st.Mode) & 0777
	}

	// Two sessions for one user set the directory up at once, so the temp name
	// has to be unique per call, not per process.
	tmp := tempPrefix(name) + strconv.FormatUint(rand.Uint64(), 36) + tempSuffix
	tmpPath := filepath.Join(parent.Name(), tmp)
	fd, err := unix.Openat(dirfd, tmp,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return &os.PathError{Op: "open", Path: tmpPath, Err: err}
	}
	f := os.NewFile(uintptr(fd), tmpPath)
	// O_CREAT applies mode &^ umask, which would narrow what was carried over.
	if err := unix.Fchmod(fd, mode); err != nil {
		_ = f.Close()
		_ = unix.Unlinkat(dirfd, tmp, 0)
		return &os.PathError{Op: "chmod", Path: tmpPath, Err: err}
	}
	if err := fchownUnlessUnset(fd, uid, gid); err != nil {
		_ = f.Close()
		_ = unix.Unlinkat(dirfd, tmp, 0)
		return &os.PathError{Op: "chown", Path: tmpPath, Err: err}
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if err := cmp.Or(writeErr, closeErr); err != nil {
		_ = unix.Unlinkat(dirfd, tmp, 0)
		return err
	}

	if err := unix.Renameat(dirfd, tmp, dirfd, name); err != nil {
		_ = unix.Unlinkat(dirfd, tmp, 0)
		return &os.PathError{Op: "rename", Path: path, Err: err}
	}
	return nil
}
