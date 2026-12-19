package exposure

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	nsswitchPath      = "/etc/nsswitch.conf"
	osReleasePath     = "/etc/os-release"
	vendorReleasePath = "/usr/lib/os-release"
)

// Keep the general no-follow rule outside the two standard root-owned links.
type sudoSystemFiles struct{ systemFiles }

func (s sudoSystemFiles) load(ctx context.Context, name string) loaded {
	l := s.systemFiles.load(ctx, name)
	if (name != nsswitchPath && name != osReleasePath) || l.status != statusRejected {
		return l
	}
	dir, base, dirs, _, ok := s.f.walkDirs(name, ownerRule{system: true}, false)
	if !ok {
		return l
	}
	defer func() { _ = unix.Close(dir) }()
	for _, d := range dirs {
		if d.mode&0022 != 0 {
			return l
		}
	}
	fd, err := s.f.openAt(dir, base, unix.O_PATH)
	if err != nil {
		return l
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFLNK || s.f.mapOwner(name, st.Uid) != 0 {
		return l
	}
	const authselect = "/etc/authselect/nsswitch.conf"
	var buf [len(authselect) + 1]byte
	n, err := unix.Readlinkat(fd, "", buf[:])
	if err != nil {
		return l
	}
	target := string(buf[:n])
	if name == osReleasePath {
		if target != vendorReleasePath && target != "../usr/lib/os-release" {
			return l
		}
		target = vendorReleasePath
	} else if target != authselect {
		return l
	}
	data, parents := s.f.readContext(ctx, target, ownerRule{system: true})
	for _, d := range parents {
		if d.mode&0022 != 0 {
			return l
		}
	}
	return data
}

// Keep relative includes anchored to the file we read. Only a missing
// administrator file allows the vendor copy to take its place.
func localSudoPath(src sudoSource, path string) string {
	if src.absent(path) && !src.absent("/usr"+path) {
		return "/usr" + path
	}
	return path
}

func suseHost(src sudoSource) bool {
	ctx := context.Background()
	release := src.load(ctx, osReleasePath)
	if release.status == statusAbsent {
		release = src.load(ctx, vendorReleasePath)
	}
	if !trustedFile(release) {
		return false
	}
	ids := map[string]string{}
	for line := range strings.SplitSeq(string(release.data), "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found || (key != "ID" && key != "ID_LIKE") {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if strings.ContainsAny(value, "\"'\\") {
			return false
		}
		if _, duplicate := ids[key]; duplicate {
			return false
		}
		ids[key] = value
	}
	for _, family := range append(strings.Fields(ids["ID_LIKE"]), ids["ID"]) {
		switch family {
		case "suse", "sles", "sled", "sles_sap", "opensuse", "opensuse-leap", "opensuse-tumbleweed":
			return true
		}
	}
	return false
}

// Keep every listed source even when an NSS action could stop the search.
// Dropping a later service could hide a group supplied by that service.
func nssServices(text string) ([]string, bool) {
	var services []string
	for text = strings.TrimSpace(text); text != ""; text = strings.TrimSpace(text) {
		if text[0] != '[' {
			end := strings.IndexAny(text, " []\t")
			if end < 0 {
				return append(services, text), true
			}
			if end == 0 {
				return nil, false
			}
			services = append(services, text[:end])
			text = text[end:]
			continue
		}
		block, rest, ok := strings.Cut(text[1:], "]")
		if !ok || len(services) == 0 || strings.TrimSpace(block) == "" {
			return nil, false
		}
		for _, field := range strings.Fields(strings.ToUpper(block)) {
			status, action, _ := strings.Cut(field, "=")
			switch strings.TrimPrefix(status, "!") {
			case "SUCCESS", "NOTFOUND", "UNAVAIL", "TRYAGAIN":
			default:
				return nil, false
			}
			switch action {
			case "CONTINUE", "RETURN":
			case "MERGE":
				if status != "SUCCESS" || strings.TrimSpace(rest) == "" {
					return nil, false
				}
			default:
				return nil, false
			}
		}
		text = rest
	}
	return services, true
}

type sudoSources uint8

const (
	externalSudoSources sudoSources = iota
	localSudoOnly
	localSudoWithoutSSSD
)

func localSudoSources(src sudoSource, accounts []passwdEntry) sudoSources {
	ctx := context.Background()
	ns := src.load(ctx, localSudoPath(src, nsswitchPath))
	if !trustedFile(ns) {
		return externalSudoSources
	}
	seen := map[string]bool{}
	var sssIdentity, sssPolicy, ldap, systemd bool
	for line := range strings.SplitSeq(string(ns.data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if strings.Contains(line, "\\") {
			return externalSudoSources
		}
		k, v, _ := strings.Cut(line, ":")
		key := strings.ToLower(strings.TrimSpace(k))
		switch key {
		case "passwd", "group", "initgroups", "sudoers":
			if seen[key] {
				return externalSudoSources
			}
			seen[key] = true
			files := false
			sources, ok := nssServices(v)
			if !ok {
				return externalSudoSources
			}
			for _, source := range sources {
				switch source {
				case "files":
					files = true
				case "compat":
					if key == "sudoers" {
						return externalSudoSources
					}
					files = true
				case "systemd":
					systemd = true
					if key == "sudoers" {
						return externalSudoSources
					}
				case "ldap":
					if key != "sudoers" {
						return externalSudoSources
					}
					ldap = true
				case "sss":
					if key == "sudoers" {
						sssPolicy = true
					} else {
						sssIdentity = true
					}
				default:
					return externalSudoSources
				}
			}
			if !files {
				return externalSudoSources
			}
		}
	}
	if !seen["passwd"] || !seen["group"] {
		return externalSudoSources
	}
	// systemd can merge additional memberships, including records
	// installed after the login. A live provider can do the same.
	if systemd {
		for _, dir := range []string{"/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb", "/run/systemd/userdb"} {
			names, l := src.list(ctx, dir)
			if !l.complete() {
				return externalSudoSources
			}
			for _, name := range names {
				if dir != "/run/systemd/userdb" {
					return externalSudoSources
				}
				// NSS and drop-in sources are checked separately. The
				// multiplexer forwards queries and DynamicUser supplies
				// no supplementary memberships.
				switch name {
				case "io.systemd.DynamicUser", "io.systemd.Multiplexer", "io.systemd.NameServiceSwitch", "io.systemd.DropIn":
				default:
					return externalSudoSources
				}
			}
		}
	}
	if ldap {
		for _, p := range []string{"/etc/sudo-ldap.conf", "/etc/ldap.conf", "/etc/openldap/ldap.conf", "/etc/ldap/ldap.conf"} {
			if !src.absent(p) {
				return externalSudoSources
			}
		}
	}
	if (sssPolicy || sssIdentity) && !sssdUnconfigured(src, sssdAccount(accounts)) {
		return externalSudoSources
	}
	if sssIdentity {
		return localSudoWithoutSSSD
	}
	return localSudoOnly
}

const sssdPipes = "/var/lib/sss/pipes"

// An authselect profile and an enabled unit can both be distribution
// defaults. Only check protected configuration and live responders.
func sssdUnconfigured(src sudoSource, service passwdEntry) bool {
	// openSUSE ships its vendor configuration under /usr/etc.
	return src.sssdDirClear("/etc/sssd", service, "sssd.conf") &&
		src.sssdDirClear("/etc/sssd/conf.d", service) &&
		src.sssdDirClear("/usr/etc/sssd", service, "sssd.conf") &&
		src.sssdDirClear(sssdPipes, service, "sudo", "nss")
}

// Use the same local account snapshot as the invoking user. A zero value
// permits only root-owned directories.
func sssdAccount(accounts []passwdEntry) passwdEntry {
	var service passwdEntry
	for _, a := range accounts {
		if a.name == "sssd" && a.uid > 0 && a.uid < 1000 {
			service = a
		}
	}
	for _, a := range accounts {
		if a.uid == service.uid && a.name != "sssd" {
			return passwdEntry{}
		}
	}
	return service
}

func trustedSSSDDir(path string, uid, mode uint32, service passwdEntry) bool {
	if mode&0022 != 0 {
		return false
	}
	switch path {
	case "/etc/sssd", "/etc/sssd/conf.d", "/var/lib/sss", sssdPipes:
		return uid == 0 || uid == service.uid
	default:
		return uid == 0
	}
}

// Check named entries or, for conf.d, require an empty directory.
// Never follow links or use service ownership to read file contents.
func (s sudoSystemFiles) sssdDirClear(path string, service passwdEntry, names ...string) bool {
	f := s.f
	if !validPath(path) || f.mapOwner("/", f.root.Uid) != 0 || f.root.Mode&0022 != 0 {
		return false
	}
	dir := f.rootFD
	defer func() {
		if dir != f.rootFD {
			_ = unix.Close(dir)
		}
	}()
	prefix := ""
	for part := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		fd, st, err := f.openDirectory(dir, part)
		if err != nil {
			return errors.Is(err, unix.ENOENT)
		}
		if dir != f.rootFD {
			_ = unix.Close(dir)
		}
		dir = fd
		prefix += "/" + part
		uid := f.mapOwner(prefix, st.Uid)
		if !trustedSSSDDir(prefix, uid, st.Mode, service) {
			return false
		}
	}
	if len(names) == 0 {
		fd, err := f.openAt(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return false
		}
		d := os.NewFile(uintptr(fd), path)
		defer func() { _ = d.Close() }()
		entries, err := d.Readdirnames(1)
		return len(entries) == 0 && errors.Is(err, io.EOF)
	}
	for _, name := range names {
		if path == sssdPipes {
			if !s.responderAbsent(dir, name) {
				return false
			}
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return false
		}
	}
	return true
}

// Pin the entry under the verified directory. Connect without sending a
// request or waiting for space in the listen queue. Only a refused connection
// to the same socket proves it is stale. Other errors leave sudo to the host.
func (s sudoSystemFiles) responderAbsent(dir int, name string) bool {
	fd, err := s.f.openAt(dir, name, unix.O_PATH)
	if err != nil {
		return errors.Is(err, unix.ENOENT)
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return false
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return true
	}

	sock, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(sock) }()
	addr := &unix.SockaddrUnix{Name: "/proc/self/fd/" + strconv.Itoa(fd)}
	if !errors.Is(unix.Connect(sock, addr), unix.ECONNREFUSED) {
		return false
	}
	var current unix.Stat_t
	return unix.Fstatat(dir, name, &current, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		current.Dev == st.Dev && current.Ino == st.Ino
}
