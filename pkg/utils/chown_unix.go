//go:build !windows

package utils

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const openDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// O_NONBLOCK keeps a FIFO from waiting for a writer; O_NOFOLLOW makes a symlink ELOOP;
// O_NOCTTY keeps a tty node from becoming the agent's controlling terminal.
const openFileFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC

var (
	errBecameDir = errors.New("became a directory")
	errTooWide   = errors.New("too many subdirectories waiting to be walked")
)

// maxPendingBytes caps the names of subdirectories listed but not yet walked, so a tree with
// millions of them fails the walk instead of exhausting the agent's memory. An archive walk is
// exempt: account deletion retries it on the same tree, so failing there would never finish.
var maxPendingBytes = 16 << 20

const stringHeader = 16 // what a string costs beside its bytes

// Tests set these to race the walk; left nil, the walk builds no path it does not report.
var (
	afterReadDir func(dir string)
	beforeOpen   func(child string) // after the stat, before the open
)

// A frame holds its own name, not its path: paths held per level grow with the square of
// the depth, and a user can nest a chain deep enough to exhaust the root agent's memory.
type dirFrame struct {
	name     string
	dev, ino uint64
	subdirs  []string
	pending  int // bytes subdirs added to chownWalk.pending
}

type chownWalk struct {
	uid, gid, linkOwner int
	archive             bool
	skipped             int
	pending             int
	stack               []*dirFrame // stack[0].name is the root path
}

// ChownRecursive changes the owner of path and everything under it. Symlinks inside the
// tree and at path itself are left alone; path's parent directories resolve as usual.
// A file under path with more than one hard link may share its inode with a file outside
// the tree, so it is chowned only when linkOwner owns it; -1 skips every such file.
// Sockets are skipped. Entries removed while the walk runs are skipped. On error, entries
// already chowned keep their new owner. skipped counts the hard-linked files left alone.
func ChownRecursive(ctx context.Context, path string, uid, gid, linkOwner int) (skipped int, err error) {
	if path == "" {
		return 0, errors.New("path must not be empty")
	}
	path = filepath.Clean(path)

	// Open first: a stat before it would leave a window to swap the root.
	fd, err := unix.Open(path, openDirFlags, 0)
	if err == nil {
		return chownTree(ctx, fd, path, uid, gid, linkOwner, false /* archive */)
	}
	if !errors.Is(err, unix.ENOTDIR) && !errors.Is(err, unix.ELOOP) {
		return 0, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	// Not a directory, and Linux reports a symlink to a file as ENOTDIR: treat it as a file in the tree.
	var st unix.Stat_t
	if serr := unix.Fstatat(unix.AT_FDCWD, path, &st, unix.AT_SYMLINK_NOFOLLOW); serr != nil {
		return 0, &os.PathError{Op: "stat", Path: path, Err: serr}
	}
	switch uint32(st.Mode) & unix.S_IFMT {
	case unix.S_IFLNK:
		return 0, nil
	case unix.S_IFDIR:
		return 0, &os.PathError{Op: "open", Path: path, Err: err} // became a directory after the open
	}
	left, err := chownFile(unix.AT_FDCWD, path, &st, uid, gid, linkOwner, false /* archive */)
	if err != nil {
		return 0, &os.PathError{Op: "chown", Path: path, Err: err}
	}
	if left {
		return 1, nil
	}
	return 0, nil
}

// ChownDirRecursive is ChownRecursive for a tree whose root must be a directory: a root
// that is a symlink or any other file fails with ELOOP or ENOTDIR and is left alone.
func ChownDirRecursive(ctx context.Context, path string, uid, gid, linkOwner int) (skipped int, err error) {
	if path == "" {
		return 0, errors.New("path must not be empty")
	}
	path = filepath.Clean(path)
	fd, err := unix.Open(path, openDirFlags, 0)
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return chownTree(ctx, fd, path, uid, gid, linkOwner, false /* archive */)
}

// chownTree takes ownership of fd, the open root. It holds a fixed number of fds whatever the
// depth, so depth cannot hit the fd limit, and fails closed when ".." is not the directory it left.
func chownTree(ctx context.Context, fd int, root string, uid, gid, linkOwner int, archive bool) (skipped int, err error) {
	w := &chownWalk{uid: uid, gid: gid, linkOwner: linkOwner, archive: archive}
	defer func() {
		if cerr := unix.Close(fd); cerr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", root, cerr) // only a finished walk is back at root
		}
	}()

	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := w.enterDir(ctx, fd, root); err != nil {
		return w.skipped, err
	}
	for {
		if err := ctx.Err(); err != nil {
			return w.skipped, err
		}
		cur := w.stack[len(w.stack)-1]
		if len(cur.subdirs) == 0 {
			w.pending -= cur.pending
			w.stack[len(w.stack)-1] = nil // the backing array would keep its names alive
			w.stack = w.stack[:len(w.stack)-1]
			if len(w.stack) == 0 {
				return w.skipped, nil
			}
			parent := w.stack[len(w.stack)-1]
			pfd, err := openChownChild(fd, "..", openDirFlags, archive)
			if err != nil {
				return w.skipped, fmt.Errorf("open %s: %w", w.path(""), err)
			}
			_ = unix.Close(fd)
			fd = pfd
			dev, ino, err := dirID(fd)
			if err != nil {
				return w.skipped, fmt.Errorf("stat %s: %w", w.path(""), err)
			}
			if dev != parent.dev || ino != parent.ino {
				return w.skipped, fmt.Errorf("%s changed while walking", w.path(""))
			}
			continue
		}

		name := cur.subdirs[0]
		cur.subdirs = cur.subdirs[1:]
		isDir, err := w.entry(fd, name) // listed as a directory, but it may have changed since
		if err != nil {
			return w.skipped, err
		}
		if !isDir {
			continue
		}
		if beforeOpen != nil {
			beforeOpen(w.path(name))
		}
		cfd, err := openChownChild(fd, name, openDirFlags, archive)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return w.skipped, fmt.Errorf("open %s: %w", w.path(name), err) // ELOOP or ENOTDIR: replaced, fail closed
		}
		_ = unix.Close(fd)
		fd = cfd
		if err := w.enterDir(ctx, fd, name); err != nil {
			return w.skipped, err
		}
	}
}

func (w *chownWalk) path(name string) string {
	parts := make([]string, 0, len(w.stack)+1)
	for _, f := range w.stack {
		parts = append(parts, f.name)
	}
	return filepath.Join(append(parts, name)...)
}

// enterDir pushes the directory behind fd, chowns it, then lists it a batch at a time,
// chowning the files it lists and keeping only the subdirectories for the walk to enter.
func (w *chownWalk) enterDir(ctx context.Context, fd int, name string) error {
	frame := &dirFrame{name: name}
	w.stack = append(w.stack, frame)
	dev, ino, err := dirID(fd)
	if err != nil {
		return fmt.Errorf("stat %s: %w", w.path(""), err)
	}
	frame.dev, frame.ino = dev, ino
	if err := unix.Fchown(fd, w.uid, w.gid); err != nil {
		return fmt.Errorf("chown %s: %w", w.path(""), err)
	}
	lfd, err := unix.Openat(fd, ".", openDirFlags, 0) // os.File owns the fd it wraps; the walk closes fd itself
	if err != nil {
		return fmt.Errorf("open %s: %w", w.path(""), err)
	}
	list := os.NewFile(uintptr(lfd), name)
	defer func() { _ = list.Close() }()

	entryFailed := false // entry errors already name their path
	err = EachName(ctx, list, func(name string) error {
		isDir, err := w.entry(fd, name)
		if err != nil {
			entryFailed = true
			return err
		}
		if isDir {
			frame.pending += len(name) + stringHeader
			w.pending += len(name) + stringHeader
			if !w.archive && w.pending > maxPendingBytes {
				entryFailed = true
				return fmt.Errorf("walk %s: %w", w.path(""), errTooWide)
			}
			frame.subdirs = append(frame.subdirs, name)
		}
		return nil
	})
	if err != nil {
		if entryFailed || ctx.Err() != nil {
			return err
		}
		return fmt.Errorf("read %s: %w", w.path(""), err)
	}
	if afterReadDir != nil {
		afterReadDir(w.path(""))
	}
	return nil
}

// entry chowns name under fd unless it is a directory, which it reports back for the
// walk to enter. Symlinks and entries already removed are left alone.
func (w *chownWalk) entry(fd int, name string) (isDir bool, err error) {
	var st unix.Stat_t
	if err := statChownChild(fd, name, &st, w.archive); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", w.path(name), err)
	}
	switch uint32(st.Mode) & unix.S_IFMT {
	case unix.S_IFLNK:
		return false, nil
	case unix.S_IFDIR:
		return true, nil
	}
	if beforeOpen != nil {
		beforeOpen(w.path(name))
	}
	left, err := chownFile(fd, name, &st, w.uid, w.gid, w.linkOwner, w.archive)
	if errors.Is(err, errBecameDir) {
		return true, nil // the walk reopens it as a directory and checks it again
	}
	if err != nil {
		return false, fmt.Errorf("chown %s: %w", w.path(name), err)
	}
	if left {
		w.skipped++
	}
	return false, nil
}

// chownFile chowns a non-directory through its own descriptor, so the inode whose link
// count was checked is the one chowned. st holds the walk's stat of name. left reports a
// hard-linked file left alone.
func chownFile(dirfd int, name string, st *unix.Stat_t, uid, gid, linkOwner int, archive bool) (left bool, err error) {
	fd, err := openChownChild(dirfd, name, openFileFlags, archive)
	switch {
	case err == nil:
		defer func() { _ = unix.Close(fd) }()
		if err := unix.Fstat(fd, st); err != nil {
			return false, err
		}
		if uint32(st.Mode)&unix.S_IFMT == unix.S_IFDIR {
			return false, errBecameDir
		}
		if !mayChown(st, linkOwner) {
			return true, nil
		}
		return false, unix.Fchown(fd, uid, gid)
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ELOOP):
		return false, nil // removed, or swapped for a symlink
	case errors.Is(err, unix.ENXIO), errors.Is(err, unix.EOPNOTSUPP):
		return false, nil // a socket: Linux and macOS refuse to open one with these
	case errors.Is(err, unix.EACCES) && !archive && unix.Geteuid() != 0:
		// By name, but a non-root walk can chown nothing but its own files.
		if !mayChown(st, linkOwner) {
			return true, nil
		}
		if err := unix.Fchownat(dirfd, name, uid, gid, unix.AT_SYMLINK_NOFOLLOW); err != nil &&
			!errors.Is(err, unix.ENOENT) {
			return false, err
		}
		return false, nil
	}
	return false, err
}

func mayChown(st *unix.Stat_t, linkOwner int) bool {
	return st.Nlink <= 1 || int64(st.Uid) == int64(linkOwner)
}

func dirID(fd int) (dev, ino uint64, err error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, 0, err
	}
	return uint64(st.Dev), st.Ino, nil
}
