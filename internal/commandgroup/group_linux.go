package commandgroup

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

const ownershipAttribute = "trusted.alpamon.command"

// Keep unmarked directories recognizable from creation through deferred cleanup.
var unmarked sync.Map

var groupWarning sync.Once

type groupKey struct{}

func warnGroup() {
	groupWarning.Do(func() {
		log.Warn().Msg("Alpamon could not track a command cgroup. Sudo checks may be incomplete after session close or agent restart.")
	})
}

// Owner returns the nearest owning launch group, or an empty string.
func Owner(group string) string {
	return owner("/sys/fs/cgroup", group, ownershipAttribute)
}

func owner(root, group, attribute string) string {
	if !filepath.IsAbs(group) || filepath.Clean(group) != group {
		return ""
	}
	for path := group; path != "/"; path = filepath.Dir(path) {
		if !strings.HasPrefix(filepath.Base(path), prefix) {
			continue
		}
		dir := filepath.Join(root, path)
		if _, ok := unmarked.Load(dir); ok || hasMarker(dir, attribute) {
			return path
		}
	}
	return ""
}

func hasMarker(dir, attribute string) bool {
	var marker [1]byte
	n, err := unix.Lgetxattr(dir, attribute, marker[:])
	if err != nil && !errors.Is(err, unix.ENODATA) && !errors.Is(err, os.ErrNotExist) {
		warnGroup()
	}
	return err == nil && n == 1 && marker[0] == 1
}

func RealUID(pid int) string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				return fields[0]
			}
		}
	}
	return ""
}

// Keep populated directories for a later removal attempt. Membership remains
// recognizable even after the tracking entry is retired.
var retired sync.Map

func retire(dir string) {
	if err := os.Remove(dir); err == nil || os.IsNotExist(err) {
		unmarked.Delete(dir)
		retired.Delete(dir)
	} else if errors.Is(err, syscall.EBUSY) || errors.Is(err, syscall.ENOTEMPTY) {
		retired.Store(dir, struct{}{})
	}
}

func Unsupported(cmd *exec.Cmd, err error) bool {
	if err == nil || cmd.SysProcAttr == nil || !cmd.SysProcAttr.UseCgroupFD {
		return false
	}
	var startErr *os.PathError
	if !errors.As(err, &startErr) || startErr.Op != "fork/exec" {
		return false
	}
	var errno syscall.Errno
	if !errors.As(startErr.Err, &errno) {
		return false
	}
	switch errno {
	case syscall.E2BIG, syscall.ENOSYS, syscall.EINVAL, syscall.EOPNOTSUPP, syscall.EPERM, syscall.EACCES, syscall.EBUSY, syscall.ENOENT:
		warnGroup()
		cmd.SysProcAttr.UseCgroupFD = false
		cmd.SysProcAttr.CgroupFD = 0
		return true
	}
	return false
}

// Path reads the unified hierarchy from the agent's cgroup namespace.
func Path(pid int) string {
	return unifiedPath(groupFile(pid))
}

func groupFile(pid int) string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return ""
	}
	return string(data)
}

// SessionPath returns the group that decides whether a process belongs to a
// service. The unified path wins unless it is missing or "/", as on cgroup v1
// hosts, where the name=systemd path is used. An invalid path is "".
func SessionPath(pid int) string {
	return sessionPath(groupFile(pid))
}

func sessionPath(data string) string {
	unified := ""
	for line := range strings.SplitSeq(data, "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return ""
		}
		if path != "/" {
			return path
		}
		unified = path
	}
	systemd := ""
	for line := range strings.SplitSeq(data, "\n") {
		id, rest, _ := strings.Cut(line, ":")
		controllers, path, _ := strings.Cut(rest, ":")
		if !strings.Contains(","+controllers+",", ",name=systemd,") {
			continue
		}
		hierarchy, err := strconv.ParseUint(id, 10, 32)
		if err != nil || hierarchy == 0 || systemd != "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return ""
		}
		systemd = path
	}
	if systemd != "" {
		return systemd
	}
	return unified
}

func unifiedPath(data string) string {
	for line := range strings.SplitSeq(data, "\n") {
		if path, ok := strings.CutPrefix(line, "0::"); ok && filepath.IsAbs(path) && filepath.Clean(path) == path {
			return path
		}
	}
	return ""
}

// Prepare creates a private child in the agent's delegated hierarchy.
func Prepare(ctx context.Context) (context.Context, string, func()) {
	CleanupEmpty()
	return prepare(ctx, Path(os.Getpid()), "/sys/fs/cgroup", ownershipAttribute, os.MkdirTemp)
}

func prepare(ctx context.Context, parent, root, attribute string, mkdir func(string, string) (string, error)) (context.Context, string, func()) {
	if parent == "" {
		return ctx, "", func() {}
	}
	base := filepath.Join(root, parent)
	if _, err := os.Stat(filepath.Join(base, "cgroup.controllers")); err != nil {
		warnGroup()
		return ctx, "", func() {}
	}
	retired.Range(func(key, value any) bool {
		retire(key.(string))
		return true
	})
	dir, err := mkdir(base, prefix+rand.Text()+"-")
	if err != nil {
		warnGroup()
		return ctx, "", func() {}
	}
	file, err := os.Open(dir)
	if err != nil {
		warnGroup()
		_ = os.Remove(dir)
		return ctx, "", func() {}
	}
	// A privileged marker distinguishes our groups from similarly named siblings after restart.
	// Without a marker, cleanup after restart skips this group. The live owner
	// can still place the command and retire its directory on completion.
	if err := unix.Fsetxattr(int(file.Fd()), attribute, []byte{1}, unix.XATTR_CREATE); err != nil {
		unmarked.Store(dir, struct{}{})
		warnGroup()
	}
	return context.WithValue(ctx, groupKey{}, file), filepath.Join(parent, filepath.Base(dir)), func() { _ = file.Close(); retire(dir) }
}

func Configure(ctx context.Context, cmd *exec.Cmd) {
	if file, ok := ctx.Value(groupKey{}).(*os.File); ok {
		if cmd.SysProcAttr == nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{}
		}
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = int(file.Fd())
	}
}

func CleanupEmpty() { cleanupAtStartup() }

var cleanupAtStartup = sync.OnceFunc(func() {
	cleanupForParent(Path(os.Getpid()))
})

func cleanupForParent(parent string) {
	if parent == "" {
		groupWarning.Do(func() {
			log.Warn().Msg("No cgroup v2 path is available. Alpamon cannot track sudo requests by command or Websh cgroup.")
		})
		return
	}
	cleanupEmpty(filepath.Join("/sys/fs/cgroup", parent), ownershipAttribute)
}

func cleanupEmpty(base, attribute string) {
	entries, _ := os.ReadDir(base)
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		dir := filepath.Join(base, entry.Name())
		if hasMarker(dir, attribute) {
			// The cgroup filesystem rejects rmdir while any processes or child groups remain.
			_ = unix.Rmdir(dir)
		}
	}
}
