package fileinstall

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	labelAttribute = "security.selinux"
	aclAttribute   = "system.posix_acl_access"
)

// host is the file system to write to. Tests use a directory in place of / and
// their own user in place of root.
type host struct {
	root  string
	owner uint32
}

var system = host{root: "/"}

func (h host) install(r *Request, output io.Writer) error {
	uid, gid, err := r.ids()
	if err != nil {
		return err
	}
	content, err := h.readSource(r.Source)
	if sum := sha256.Sum256(content); err != nil || hex.EncodeToString(sum[:]) != r.SHA256 {
		return errSource
	}
	dir, exists, err := h.openParent(r.Target)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dir) }()

	// The rest is short. Finish it or undo it, whatever sudo passes on.
	signal.Ignore(unix.SIGHUP, unix.SIGINT, unix.SIGQUIT, unix.SIGTERM, unix.SIGALRM, unix.SIGPIPE,
		unix.SIGUSR1, unix.SIGUSR2, unix.SIGTSTP, unix.SIGTTIN, unix.SIGTTOU, unix.SIGXFSZ)
	if err := replace(dir, path.Base(r.Target), content, uid, gid, r.Mode); err != nil {
		return fmt.Errorf("%s was not changed: %w", r.Target, err)
	}
	if err := unix.Fsync(dir); err != nil {
		return fmt.Errorf("%s was replaced, but the change may be lost if the server loses power now: %w", r.Target, err)
	}
	if !exists {
		restoreLabel(r.Target, output)
	}
	return nil
}

// readSource looks at the file first and opens it only if it has something to
// read: opening a device can already do something, and the files of /proc have
// the size 0. It then opens the file it looked at, whatever name has by then.
func (h host) readSource(name string) ([]byte, error) {
	dir, err := h.walk(name, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dir) }()
	found, err := unix.Openat(dir, path.Base(name), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(found) }()
	var info unix.Stat_t
	if err := unix.Fstat(found, &info); err != nil {
		return nil, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG || info.Size > MaxSize {
		return nil, errSource
	}
	if info.Size == 0 {
		return nil, nil
	}
	file, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", found))
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	content, err := io.ReadAll(io.LimitReader(file, MaxSize+1))
	if err == nil && len(content) > MaxSize {
		err = errSource
	}
	return content, err
}

func openDirectory(dir int, name string) (int, error) {
	return unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

// walk opens the directory of file one part at a time, so that no part is a
// symlink, and calls check, if there is one, for each.
func (h host) walk(file string, check func(name string, dir int) error) (int, error) {
	dir, name := unix.AT_FDCWD, h.root
	parts := strings.Split(strings.TrimPrefix(file, "/"), "/")
	for i := range parts {
		next, err := openDirectory(dir, name)
		if dir >= 0 {
			_ = unix.Close(dir)
		}
		at := "/" + path.Join(parts[:i]...)
		if err != nil {
			return -1, fmt.Errorf("%s must be a directory and not a symlink: %w", at, err)
		}
		if check != nil {
			if err := check(at, next); err != nil {
				_ = unix.Close(next)
				return -1, err
			}
		}
		dir, name = next, parts[i]
	}
	return dir, nil
}

// openParent opens the directory of target and checks it, every directory above
// it, and the target.
func (h host) openParent(target string) (dir int, exists bool, err error) {
	dir, err = h.walk(target, func(name string, dir int) error {
		var info unix.Stat_t
		if err := unix.Fstat(dir, &info); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if info.Uid != h.owner || info.Mode&(unix.S_IWGRP|unix.S_IWOTH) != 0 {
			return fmt.Errorf("%s must belong to root and be writable by root only. "+
				"Nothing was written. Plain `sudo install` still works, but it checks neither the content nor the directory", name)
		}
		return nil
	})
	if err != nil {
		return -1, false, err
	}
	var info unix.Stat_t
	err = unix.Fstatat(dir, path.Base(target), &info, unix.AT_SYMLINK_NOFOLLOW)
	switch {
	case errors.Is(err, unix.ENOENT):
		return dir, false, nil
	case err != nil:
		err = fmt.Errorf("%s: %w", target, err)
	case info.Mode&unix.S_IFMT != unix.S_IFREG:
		err = fmt.Errorf("%s exists and is not a regular file. Nothing was written", target)
	default:
		return dir, true, nil
	}
	_ = unix.Close(dir)
	return -1, false, err
}

// newFile is the name of the new file in its temporary directory.
const newFile = "new"

// temporaryPrefix starts the names of the temporary directories for one target.
// Programs that read every file of a configuration directory skip a directory,
// or a name with a leading dot, or both.
func temporaryPrefix(base string) string {
	sum := sha256.Sum256([]byte(base))
	return ".alpamon-install-" + hex.EncodeToString(sum[:8]) + "-"
}

func removeTemporary(dir int, name string) error {
	if temporary, err := openDirectory(dir, name); err == nil {
		_ = unix.Unlinkat(temporary, newFile, 0)
		_ = unix.Close(temporary)
	}
	return unix.Unlinkat(dir, name, unix.AT_REMOVEDIR)
}

// removeLeftovers removes what interrupted runs for the same target left. If
// one is still running, it fails and reports that nothing changed.
func removeLeftovers(dir int, prefix string) {
	fd, err := openDirectory(dir, ".")
	if err != nil {
		return
	}
	list := os.NewFile(uintptr(fd), ".")
	defer func() { _ = list.Close() }()
	names, _ := list.Readdirnames(-1)
	for _, name := range names {
		if strings.HasPrefix(name, prefix) {
			_ = removeTemporary(dir, name)
		}
	}
}

// replace writes content to a new file in a new directory in dir and renames it
// to base. If it returns an error, base is what it was.
func replace(dir int, base string, content []byte, uid, gid int, mode uint32) (err error) {
	prefix := temporaryPrefix(base)
	removeLeftovers(dir, prefix)
	name := prefix + rand.Text()
	if err := unix.Mkdirat(dir, name, 0o700); err != nil {
		return err
	}
	defer func() {
		removeErr := removeTemporary(dir, name)
		switch {
		case err == nil:
			// The target is in place. The next run removes what is left.
		case errors.Is(err, unix.EBUSY):
			err = fmt.Errorf("it is a mount point: %w", err)
		case errors.Is(err, unix.ENOENT):
			err = fmt.Errorf("another command is replacing it at the same time: %w", err)
		default:
			err = errors.Join(err, removeErr)
		}
	}()
	temporary, err := openDirectory(dir, name)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(temporary) }()
	fd, err := unix.Openat(temporary, newFile, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), newFile)
	defer func() { _ = file.Close() }()
	if err := fill(dir, base, file, content, uid, gid, mode); err != nil {
		return err
	}
	return unix.Renameat(temporary, newFile, dir, base)
}

func fill(dir int, base string, file *os.File, content []byte, uid, gid int, mode uint32) error {
	fd := int(file.Fd())
	if _, err := file.Write(content); err != nil {
		return err
	}
	if err := keepLabel(dir, base, fd); err != nil {
		return err
	}
	// An entry inherited from the directory would allow more than mode says.
	if err := unix.Fremovexattr(fd, aclAttribute); err != nil && !noAttribute(err) {
		return err
	}
	if err := unix.Fchown(fd, uid, gid); err != nil {
		return fmt.Errorf("could not set the owner: %w", err)
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return fmt.Errorf("could not set the mode: %w", err)
	}
	return file.Sync()
}

func noAttribute(err error) bool {
	return errors.Is(err, unix.ENODATA) || errors.Is(err, unix.EOPNOTSUPP)
}

// keepLabel gives the new file the SELinux label of the one it replaces.
func keepLabel(dir int, base string, fd int) error {
	old, err := unix.Openat(dir, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("could not read the SELinux label: %w", err)
	}
	defer func() { _ = unix.Close(old) }()
	label := make([]byte, 4096)
	size, err := unix.Fgetxattr(old, labelAttribute, label)
	if noAttribute(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("could not read the SELinux label: %w", err)
	}
	current := make([]byte, 4096)
	if n, err := unix.Fgetxattr(fd, labelAttribute, current); err == nil && bytes.Equal(current[:n], label[:size]) {
		return nil
	}
	if err := unix.Fsetxattr(fd, labelAttribute, label[:size], 0); err != nil && !noAttribute(err) {
		return fmt.Errorf("could not keep the SELinux label: %w", err)
	}
	return nil
}

// restoreLabel gives a new file the label that the SELinux policy has for its
// path. Until then it has the one its directory gives.
func restoreLabel(target string, output io.Writer) {
	if _, err := os.Stat("/sys/fs/selinux/enforce"); err != nil {
		return
	}
	cmd := exec.Command("/usr/sbin/restorecon", target)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Dir = "/"
	if said, err := cmd.CombinedOutput(); err != nil {
		_, _ = fmt.Fprintf(output, "Could not set the SELinux label: %v %s\n", err, bytes.TrimSpace(said))
	}
}

// Available reports whether this process is root and the packaged alpamon.
func Available() bool {
	self, selfErr := os.Stat("/proc/self/exe")
	packaged, err := os.Stat(ProgramPath)
	return os.Getuid() == 0 && os.Geteuid() == 0 && selfErr == nil && err == nil && os.SameFile(self, packaged)
}
