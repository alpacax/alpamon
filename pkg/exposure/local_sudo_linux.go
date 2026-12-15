package exposure

import (
	"bytes"
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
)

const (
	packagePath           = "/etc/sudoers.d/alpacon"
	packageGrant          = "%alpacon ALL=(ALL) ALL\n"
	packageTimeout        = "Defaults:%alpacon timestamp_timeout=0\n"
	packageTarget         = "Defaults:%alpacon !targetpw\n"
	packageNoninteractive = "Defaults:%alpacon noninteractive_auth\n"
)

// OnlyAlpaconSudoGrant reports whether the package supplies the only possible
// grant for a verified local sudo peer. Read a fresh policy on each request.
// An incomplete view leaves the host's normal sudo decision in place.
func OnlyAlpaconSudoGrant(pid int, uid string) (bool, string) {
	f, err := newFSReader("/", func(_ string, id uint32) uint32 { return id })
	if err != nil {
		return false, "cannot open system files"
	}
	defer f.close()
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return false, "cannot read process groups"
	}
	return localSudoGrant(systemFiles{f}, uid, string(status))
}

type sudoAccount struct {
	name   string
	groups map[string]bool
}

func (a sudoAccount) matches(users []sudoUser) bool {
	for _, u := range users {
		if u.group {
			if a.groups[strings.ToLower(u.name)] {
				return true
			}
		} else if u.name == "ALL" || strings.EqualFold(u.name, a.name) {
			return true
		}
	}
	return false
}

// Include both the process and database groups. A login can predate a
// membership change, and sudo can consult either set.
func invokingGroups(status, uid string) (map[uint32]bool, bool) {
	gids := map[uint32]bool{}
	var user, primary, supplementary bool
	for line := range strings.SplitSeq(status, "\n") {
		key, rest, _ := strings.Cut(line, ":")
		switch key {
		case "Uid":
			values := strings.Fields(rest)
			if user || len(values) != 4 || values[0] != uid {
				return nil, false
			}
			user = true
		case "Gid", "Groups":
			values := strings.Fields(rest)
			if key == "Gid" {
				if primary || len(values) != 4 {
					return nil, false
				}
				primary = true
				values = values[:1]
			} else {
				if supplementary {
					return nil, false
				}
				supplementary = true
			}
			for _, s := range values {
				gid, err := strconv.ParseUint(s, 10, 32)
				if err != nil {
					return nil, false
				}
				gids[uint32(gid)] = true
			}
		}
	}
	return gids, user && primary && supplementary
}

func trustedFile(l loaded) bool {
	return l.usable() && l.complete() && l.mode&0022 == 0 && !bytes.ContainsRune(l.data, 0)
}

// Check external provider configuration by presence alone. Its contents
// are unnecessary for the local decision.
type sudoSource interface {
	systemSource
	absent(path string) bool
}

func (s systemFiles) absent(path string) bool {
	exists, l := s.f.exists(path)
	return !exists && l.status == statusAbsent
}

func localSudoGrant(src sudoSource, uid, status string) (bool, string) {
	ctx := context.Background()
	gids, ok := invokingGroups(status, uid)
	if !ok || uid == "0" {
		return false, "unconfirmed invoking account"
	}
	pw, gr := src.load(ctx, "/etc/passwd"), src.load(ctx, "/etc/group")
	if !trustedFile(pw) || !trustedFile(gr) {
		return false, "incomplete local account files"
	}
	passwd, groups := parsePasswd(pw.data), parseGroup(gr.data)
	if passwd.unparsed != 0 || passwd.overLimit || groups.unparsed != 0 {
		return false, "incomplete local accounts"
	}
	a := sudoAccount{groups: map[string]bool{}}
	for _, entry := range passwd.entries {
		if strconv.FormatUint(uint64(entry.uid), 10) == uid {
			if a.name != "" {
				return false, "ambiguous invoking account"
			}
			a.name = entry.name
			gids[entry.gid] = true
		}
	}
	if a.name == "" {
		return false, "unknown invoking account"
	}
	for _, group := range groups.groups {
		if slices.Contains(group.members, a.name) {
			gids[group.gid] = true
		}
	}
	member := false
	for _, group := range groups.groups {
		if gids[group.gid] {
			a.groups[strings.ToLower(group.name)] = true
			if group.name == "alpacon" {
				member = true
			}
		}
	}
	if !member {
		return false, "outside the alpacon group"
	}
	if !localSudoSources(src) {
		return false, "possible external policy or account source"
	}
	return a.onlyPackageGrant(src)
}

func localSudoSources(src sudoSource) bool {
	ctx := context.Background()
	ns := src.load(ctx, "/etc/nsswitch.conf")
	if !trustedFile(ns) {
		return false
	}
	seen := map[string]bool{}
	sss, ldap := false, false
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
			for _, source := range strings.Fields(v) {
				switch source {
				case "files":
					files = true
				case "compat":
					if key == "sudoers" {
						return false
					}
					files = true
				case "systemd":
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

// Capture the exact fragment reached during include expansion. The reporting
// parser can tolerate missing directories and partial data. Here neither
// proves the absence of an administrator's grant.
type localPolicyFiles struct {
	systemSource
	fragment   string
	incomplete bool
	size       int
}

func (p *localPolicyFiles) load(ctx context.Context, name string) loaded {
	if p.incomplete {
		return failed(statusRejected, reasonFileRejected)
	}
	l := p.systemSource.load(ctx, name)
	p.size += len(l.data)
	if !trustedFile(l) || p.size > maxReadBytes {
		p.incomplete = true
		return failed(statusRejected, reasonFileRejected)
	}
	// Do not let a continuation or an ambiguous directive turn an
	// administrator's rule into a comment or part of another rule.
	for raw := range strings.SplitSeq(string(l.data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(strings.ToLower(line), "#include") {
			word := strings.Fields(line)[0]
			if word != "#include" && word != "#includedir" {
				p.incomplete = true
			}
		}
		if !strings.HasPrefix(line, "#") && strings.Contains(line, "\\") {
			p.incomplete = true
		}
	}
	if name == packagePath {
		if p.fragment != "" {
			p.incomplete = true
		}
		p.fragment = string(l.data)
	}
	return l
}

func (p *localPolicyFiles) list(ctx context.Context, name string) ([]string, loaded) {
	names, l := p.systemSource.list(ctx, name)
	if !l.complete() || l.status != statusRead {
		p.incomplete = true
	}
	return names, l
}

func (a sudoAccount) onlyPackageGrant(src sudoSource) (bool, string) {
	ctx := context.Background()
	if !src.absent(sudoersRSPath) {
		return false, "possible alternate sudoers file"
	}
	conf := src.load(ctx, sudoConfPath)
	if conf.status != statusAbsent {
		if !trustedFile(conf) {
			return false, "unreadable sudo configuration"
		}
		for line := range strings.SplitSeq(string(conf.data), "\n") {
			line, _, _ = strings.Cut(line, "#")
			fields := strings.Fields(line)
			switch strings.Join(fields, " ") {
			case "", "Plugin sudoers_policy sudoers.so", "Plugin sudoers_io sudoers.so",
				"Set group_source static", "Set group_source dynamic", "Set group_source adaptive",
				"Plugin sudoers_audit sudoers.so", "Set disable_coredump false":
				continue
			}
			if len(fields) != 3 || fields[0] != "Plugin" || fields[1] != "approval_plugin" {
				return false, "custom sudo configuration"
			}
		}
	}
	files := &localPolicyFiles{systemSource: src}
	r := sudoReader{src: files, pol: &sudoPolicy{global: reasonSet{}}, walker: includeWalker{src: files}}
	r.file(sudoersPath, 0, true)
	if files.incomplete || len(r.pol.global) != 0 {
		return false, "incomplete sudoers files"
	}
	switch files.fragment {
	case packageGrant, packageTimeout + packageGrant,
		packageTimeout + packageTarget + packageGrant,
		packageTimeout + packageTarget + packageNoninteractive + packageGrant:
	default:
		return false, "missing or edited Alpacon fragment"
	}
	// On SUSE the stock rule requires the target password. Only exclude
	// that exact pair when the package itself supplies the override.
	target, stock := false, false
	for _, ln := range r.lines {
		if ln.source == packagePath {
			continue
		}
		text := strings.Join(strings.Fields(ln.text), " ")
		switch {
		case text == "Defaults targetpw":
			target = true
		case text == "ALL ALL=(ALL) ALL" && !stock:
			stock = true
		case strings.HasPrefix(text, "Defaults:") && strings.HasSuffix(text, " !targetpw"):
			r.defaults(ln.text)
		case strings.HasPrefix(text, "Defaults"):
			if !stockSudoDefault(text) {
				return false, "custom sudo defaults"
			}
		default:
			// Unresolved aliases, netgroups and negation leave the decision to sudo.
			// Never discard a grant based on its host, runas or command restrictions.
			r.spec(ln)
		}
		if len(r.pol.global) != 0 {
			return false, "unresolved sudoers policy"
		}
	}
	if stock && (!target || !strings.Contains(files.fragment, packageTarget)) {
		return false, "host grants sudo to all users"
	}
	for _, reason := range r.pol.userReasons {
		if a.matches(reason.users) {
			return false, "custom authentication defaults"
		}
	}
	for _, rule := range r.pol.rules {
		if rule.unsupported {
			return false, "unsupported sudoers rule"
		}
		if a.matches(rule.users) {
			return false, "possible host grant"
		}
	}
	return true, "only the Alpacon grant"
}

// Allow the distribution defaults that leave the set of users unchanged.
// match_group_by_gid is covered by looking up both sets of group IDs.
func stockSudoDefault(text string) bool {
	switch text {
	case "Defaults env_reset", "Defaults use_pty", "Defaults mail_badpass",
		"Defaults !visiblepw", "Defaults always_set_home", "Defaults !insults",
		"Defaults match_group_by_gid", "Defaults always_query_group_plugin":
		return true
	}
	name, value, ok := strings.Cut(text, "=")
	if !ok {
		return false
	}
	value = strings.TrimSpace(value)
	switch strings.TrimSpace(name) {
	case "Defaults secure_path":
		if strings.HasPrefix(value, "/") {
			return !strings.ContainsAny(value, " ,")
		}
	case "Defaults env_keep", "Defaults env_keep +":
	default:
		return false
	}
	return len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' && strings.Count(value, `"`) == 2
}
