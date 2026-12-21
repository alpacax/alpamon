package exposure

import (
	"bytes"
	"context"
	"maps"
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
	return localSudoGrant(sudoSystemFiles{systemFiles{f}}, uid, string(status))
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

// Sudo keeps the real GID even when it looks up supplementary groups afresh.
func invokingGroups(status, uid string) (uint32, map[uint32]bool, bool) {
	var realGID uint32
	var user, primary bool
	var supplementary map[uint32]bool
	for line := range strings.SplitSeq(status, "\n") {
		key, rest, _ := strings.Cut(line, ":")
		switch key {
		case "Uid":
			values := strings.Fields(rest)
			if user || len(values) != 4 || values[0] != uid {
				return 0, nil, false
			}
			user = true
		case "Gid":
			values := strings.Fields(rest)
			if primary || len(values) != 4 {
				return 0, nil, false
			}
			gid, err := strconv.ParseUint(values[0], 10, 32)
			if err != nil {
				return 0, nil, false
			}
			realGID = uint32(gid)
			primary = true
		case "Groups":
			if supplementary != nil {
				return 0, nil, false
			}
			supplementary = map[uint32]bool{}
			for _, s := range strings.Fields(rest) {
				gid, err := strconv.ParseUint(s, 10, 32)
				if err != nil {
					return 0, nil, false
				}
				supplementary[uint32(gid)] = true
			}
		}
	}
	return realGID, supplementary, user && primary && supplementary != nil
}

func trustedFile(l loaded) bool {
	return l.usable() && l.complete() && l.mode&0022 == 0 && !bytes.ContainsRune(l.data, 0)
}

// Check provider configuration and responder availability without
// reading configuration contents or requesting account data.
type sudoSource interface {
	systemSource
	absent(path string) bool
	sssdDirClear(path string, service passwdEntry, names ...string) bool
}

func (s systemFiles) absent(path string) bool {
	exists, l := s.f.exists(path)
	return !exists && l.status == statusAbsent
}

func localSudoGrant(src sudoSource, uid, status string) (bool, string) {
	ctx := context.Background()
	realGID, supplementary, ok := invokingGroups(status, uid)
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
	gids := map[uint32]bool{realGID: true}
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
	// Skip policy reads when neither group source can include this account.
	if !slices.ContainsFunc(groups.groups, func(g groupEntry) bool {
		return strings.EqualFold(g.name, "alpacon") && (gids[g.gid] || supplementary[g.gid])
	}) {
		return false, SudoNonMember
	}
	dynamic, reason := sudoDynamicGroups(src)
	if reason != "" {
		return false, reason
	}
	if !dynamic {
		maps.Copy(gids, supplementary)
	}
	resolved := map[uint32]bool{}
	for _, group := range groups.groups {
		if gids[group.gid] {
			resolved[group.gid] = true
			a.groups[strings.ToLower(group.name)] = true
		}
	}
	if !a.groups["alpacon"] {
		return false, SudoNonMember
	}
	if len(resolved) != len(gids) {
		return false, "unresolved account or process group"
	}
	sources := localSudoSources(src, passwd.entries)
	if sources == externalSudoSources {
		return false, "possible external policy or account source"
	}
	only, reason := a.onlyPackageGrant(src)
	if only && sources == localSudoWithoutSSSD {
		return true, SudoSSSDUnconfigured
	}
	return only, reason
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
		if !strings.HasPrefix(line, "#") && strings.Contains(strings.ReplaceAll(line, `\=`, ""), "\\") {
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

func sudoDynamicGroups(src sudoSource) (bool, string) {
	conf := src.load(context.Background(), localSudoPath(src, sudoConfPath))
	if conf.status == statusAbsent {
		return false, ""
	}
	if !trustedFile(conf) {
		return false, "unreadable sudo configuration"
	}
	dynamic := false
	for raw := range strings.SplitSeq(string(conf.data), "\n") {
		line, _, _ := strings.Cut(raw, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		// Leave directives ending in a possible continuation to sudo.
		if strings.HasSuffix(strings.TrimRight(raw, "\r"), "\\") {
			return false, "custom sudo configuration"
		}
		switch strings.Join(fields, " ") {
		case "Plugin sudoers_policy sudoers.so", "Plugin sudoers_io sudoers.so",
			"Plugin sudoers_audit sudoers.so", "Set disable_coredump false":
			continue
		case "Set group_source dynamic":
			dynamic = true
		case "Set group_source static", "Set group_source adaptive":
			dynamic = false
		default:
			if len(fields) != 3 || fields[0] != "Plugin" || fields[1] != "approval_plugin" {
				return false, "custom sudo configuration"
			}
		}
	}
	return dynamic, ""
}

func (a sudoAccount) onlyPackageGrant(src sudoSource) (bool, string) {
	if !src.absent(sudoersRSPath) {
		return false, "possible alternate sudoers file"
	}
	files := &localPolicyFiles{systemSource: src}
	r := sudoReader{allowDirSlash: true, src: files, pol: &sudoPolicy{global: reasonSet{}}, walker: includeWalker{src: files}}
	r.file(localSudoPath(src, sudoersPath), 0, true)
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
	// Recognize the stock SUSE password policy as a whole. Leave custom
	// authentication settings to sudo.
	target, stock := false, false
	for _, ln := range r.lines {
		if ln.source == packagePath {
			continue
		}
		text := strings.Join(strings.Fields(ln.text), " ")
		switch {
		case text == "Defaults targetpw" && !target:
			target = true
		case strings.HasPrefix(text, "Defaults"):
			if !knownSudoDefaults(text) {
				return false, "custom sudo defaults"
			}
		case text == "ALL ALL=(ALL) ALL" && !stock:
			stock = true
		case strings.HasPrefix(text, "Host_Alias "), strings.HasPrefix(text, "Cmnd_Alias "), strings.HasPrefix(text, "Cmd_Alias "):
			// These aliases cannot put a user into the subject list.
			fields := strings.SplitN(text, " ", 2)
			name, items, ok := strings.Cut(fields[1], "=")
			if !ok || !isAliasName(strings.TrimSpace(name)) || strings.TrimSpace(items) == "" {
				return false, "malformed sudoers alias"
			}
		default:
			// Only a definite mismatch on the user list can rule out a grant.
			// Host, runas and command restrictions never narrow the set here.
			tokens, ok := tokenizeSudo(ln.text)
			if !ok {
				return false, "unresolved sudoers rule"
			}
			users, rest, ok := r.specUsers(tokens)
			if !ok || len(users) == 0 {
				return false, "unresolved sudoers subjects"
			}
			if a.matches(users) {
				return false, "possible host grant"
			}
			groups, ok := splitHostGroups(rest)
			if !ok || len(groups) == 0 {
				return false, "malformed sudoers rule"
			}
			for _, group := range groups {
				if len(group.cmnds) == 0 {
					return false, "missing sudoers command"
				}
			}
		}
		if len(r.pol.global) != 0 {
			return false, "unresolved sudoers policy"
		}
	}
	if stock && (!target || !strings.Contains(files.fragment, packageTarget) || !suseHost(src)) {
		return false, "host grants sudo to all users"
	}
	if target && !stock {
		return false, "custom sudo defaults"
	}
	return true, "only the Alpacon grant"
}

func knownSudoDefaults(text string) bool {
	binding, options, ok := strings.Cut(strings.TrimPrefix(text, "Defaults"), " ")
	if !ok || (binding != "" && (len(binding) < 2 || !strings.ContainsRune(":@!>", rune(binding[0])))) {
		return false
	}
	toks, ok := tokenizeSudo(options)
	if !ok {
		return false
	}
	for _, setting := range splitOnComma(toks) {
		if len(setting) > 0 && setting[0].kind == tNot {
			setting = setting[1:]
		}
		if len(setting) == 0 || setting[0].kind != tWord || setting[0].quoted || setting[0].escaped {
			return false
		}
		name := strings.TrimRight(setting[0].text, "+-")
		if len(setting) > 1 {
			args := setting[1:]
			if args[0].text == "+" || args[0].text == "-" {
				args = args[1:]
			}
			if len(args) < 2 || args[0].kind != tEq {
				return false
			}
		}
		switch name {
		case "logfile", "log_input", "log_output", "log_passwords", "log_allowed", "log_denied", "log_exit_status",
			"log_host", "log_year", "loglinelen", "log_servers", "log_server_timeout", "log_server_keepalive",
			"log_server_verify", "log_server_cabundle", "log_server_peer_cert", "log_server_peer_key", "log_format",
			"iolog_dir", "iolog_file", "iolog_flush", "iolog_group", "iolog_mode", "iolog_user", "compress_io",
			"syslog", "syslog_goodpri", "syslog_badpri", "syslog_maxlen",
			"lecture", "lecture_file", "lecture_status_dir", "use_pty", "requiretty", "tty_tickets",
			"passwd_tries", "passwd_timeout", "passprompt", "passprompt_override",
			"timestamp_timeout", "timestamp_type", "timestampdir", "timestampowner", "secure_path",
			"env_reset", "env_editor", "env_check", "env_delete", "env_keep", "env_file", "restricted_env_file",
			"mail_always", "mail_all_cmnds", "mail_badpass", "mail_no_host", "mail_no_perms", "mail_no_user",
			"mailerpath", "mailerflags", "mailfrom", "mailto", "mailsub", "visiblepw", "always_set_home",
			"set_home", "insults", "badpass_message", "pwfeedback", "umask", "umask_override",
			"match_group_by_gid", "always_query_group_plugin":
		default:
			return false
		}
	}
	return true
}
