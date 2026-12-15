package exposure

import (
	"context"
	"strings"

	"golang.org/x/sys/unix"
)

const nsswitchPath = "/etc/nsswitch.conf"

// Authselect installs a root-owned link to one fixed configuration file.
// Leave the general reader's no-follow rule intact for all other paths.
type sudoSystemFiles struct{ systemFiles }

func (s sudoSystemFiles) load(ctx context.Context, name string) loaded {
	l := s.systemFiles.load(ctx, name)
	if name != nsswitchPath || l.status != statusRejected {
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
	const target = "/etc/authselect/nsswitch.conf"
	var buf [len(target) + 1]byte
	n, err := unix.Readlinkat(fd, "", buf[:])
	if err != nil || n != len(target) || string(buf[:n]) != target {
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

type sudoPaths struct {
	nss, conf, policy string
}

// Use the actual vendor path as the base for relative includes. An unreadable
// administrator file must never be mistaken for an absent one.
func localSudoPaths(src sudoSource) sudoPaths {
	paths := sudoPaths{nsswitchPath, sudoConfPath, sudoersPath}
	release := src.load(context.Background(), "/usr/lib/os-release")
	if !trustedFile(release) {
		return paths
	}
	for line := range strings.SplitSeq(string(release.data), "\n") {
		if line != `ID="opensuse-tumbleweed"` && line != "ID=opensuse-tumbleweed" {
			continue
		}
		for _, p := range []*string{&paths.nss, &paths.conf, &paths.policy} {
			if src.absent(*p) {
				*p = "/usr" + *p
			}
		}
		break
	}
	return paths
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

func localSudoSources(src sudoSource, nss string) bool {
	ctx := context.Background()
	ns := src.load(ctx, nss)
	if !trustedFile(ns) {
		return false
	}
	seen := map[string]bool{}
	sss, ldap, systemd := false, false, false
	for line := range strings.SplitSeq(string(ns.data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if strings.Contains(line, "\\") {
			return false
		}
		k, v, _ := strings.Cut(line, ":")
		key := strings.ToLower(strings.TrimSpace(k))
		switch key {
		case "passwd", "group", "initgroups", "sudoers":
			if seen[key] {
				return false
			}
			seen[key] = true
			files := false
			sources, ok := nssServices(v)
			if !ok {
				return false
			}
			for _, source := range sources {
				switch source {
				case "files":
					files = true
				case "compat":
					if key == "sudoers" {
						return false
					}
					files = true
				case "systemd":
					systemd = true
					if key == "sudoers" {
						return false
					}
				case "ldap":
					if key != "sudoers" {
						return false
					}
					ldap = true
				case "sss":
					sss = true
				default:
					return false
				}
			}
			if !files {
				return false
			}
		}
	}
	if !seen["passwd"] || !seen["group"] {
		return false
	}
	// systemd can merge additional memberships, including records
	// installed after the login. A live provider can do the same.
	if systemd {
		for _, dir := range []string{"/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/lib/userdb", "/run/systemd/userdb"} {
			names, l := src.list(ctx, dir)
			if !l.complete() {
				return false
			}
			for _, name := range names {
				if dir != "/run/systemd/userdb" {
					return false
				}
				// NSS and drop-in sources are checked separately. The
				// multiplexer forwards queries and DynamicUser supplies
				// no supplementary memberships.
				switch name {
				case "io.systemd.DynamicUser", "io.systemd.Multiplexer", "io.systemd.NameServiceSwitch", "io.systemd.DropIn":
				default:
					return false
				}
			}
		}
	}
	if ldap {
		for _, p := range []string{"/etc/sudo-ldap.conf", "/etc/ldap.conf", "/etc/openldap/ldap.conf", "/etc/ldap/ldap.conf"} {
			if !src.absent(p) {
				return false
			}
		}
	}
	if sss {
		for _, p := range []string{"/etc/sssd/sssd.conf", "/var/lib/sss/pipes/sudo", "/var/lib/sss/pipes/nss"} {
			if !src.absent(p) {
				return false
			}
		}
		names, l := src.list(ctx, "/etc/sssd/conf.d")
		if !l.complete() || len(names) != 0 {
			return false
		}
	}
	return true
}
