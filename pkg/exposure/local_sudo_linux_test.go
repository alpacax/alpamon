package exposure

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const localStatus = "Uid:\t1001 0 0 0\nGid:\t100 0 0 0\nGroups:\t100 42\n"
const localNSS = "passwd: files systemd\ngroup: files systemd\n"
const localPolicy = "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n"

func (m mapSource) absent(path string) bool {
	return m.load(context.Background(), path).status == statusAbsent
}

func sudoFiles() mapSource {
	return mapSource{
		files: map[string]string{
			"/etc/passwd":        "alice:x:1001:100::/home/alice:/bin/bash\n",
			"/etc/group":         "alpacon:x:42:alice\nsudo:x:27:bob\nusers:x:100:\n",
			"/etc/nsswitch.conf": localNSS,
			sudoersPath:          localPolicy,
			packagePath:          packageTimeout + packageTarget + packageGrant,
		},
		dirs:   map[string][]string{"/etc/sudoers.d": {"alpacon", "admin.bak", "sudo~"}},
		status: map[string]string{},
	}
}

func TestLocalSudoPolicy(t *testing.T) {
	const suse = "Defaults targetpw # stock\nALL   ALL=(ALL) ALL # stock\n"
	for _, tc := range []struct {
		name, policy string
		only         bool
	}{
		{"package only", "", true},
		{"unrelated", "bob ALL=(ALL) ALL", true},
		{"other user list", "bob,carol ALL=(ALL) ALL", true},
		{"user", "alice ALL=(ALL) ALL", false},
		{"other host and runas", "alice remote=(backup) /usr/bin/id", false},
		{"case", "Alice ALL=(ALL) ALL", false},
		{"group", "%users ALL=(ALL) ALL", false},
		{"second package group", "%alpacon ALL=(ALL) ALL", false},
		{"user list", "bob, alice ALL=(ALL) ALL", false},
		{"all", "ALL ALL=(ALL) ALL", false},
		{"nopasswd", "alice ALL=(ALL) NOPASSWD: /usr/bin/id", false},
		{"alias", "User_Alias OPS = alice, bob\nOPS ALL=(ALL) ALL", false},
		{"netgroup", "+ops ALL=(ALL) ALL", false},
		{"negation", "ALL,!alice ALL=(ALL) ALL", false},
		{"numeric", "#1001 ALL=(ALL) ALL", false},
		{"numeric group", "%#42 ALL=(ALL) ALL", false},
		{"invalid", "not a rule", false},
		{"malformed defaults", "Defaults not a valid setting", false},
		{"unrecognized include", `#include"/etc/local"`, false},
		{"dangling continuation", "bob ALL=(ALL) ALL\\", false},
		{"invalid defaults", "Defaults = ", false},
		{"bad include", "#include /etc/missing", false},
		{"bad include directory", "@includedir /etc/missing", false},
		{"recursive include", "@include /etc/sudoers", false},
		{"stock target password", suse, true},
		{"host target password off", suse + "Defaults !targetpw", false},
		{"group target password off", suse + "Defaults:%alpacon !targetpw", false},
		{"user target password off", suse + "Defaults:alice !targetpw", false},
		{"other target password off", suse + "Defaults:bob !targetpw", true},
		{"host passwordless", "Defaults targetpw\nALL ALL=(ALL) NOPASSWD: ALL", false},
		{"additional grant", suse + "alice ALL=(ALL) /usr/bin/id", false},
		{"duplicate grant", suse + "ALL ALL=(ALL) ALL", false},
		{"line limit", strings.Repeat("a", maxLineBytes+1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := sudoFiles()
			m.files[sudoersPath] += tc.policy + "\n"
			only, reason := localSudoGrant(m, "1001", localStatus)
			assert.Equal(t, tc.only, only, reason)
			assert.NotEmpty(t, reason)
		})
	}
}

func TestLocalSudoSources(t *testing.T) {
	const withSSS = "passwd: sss files systemd\ngroup: sss files systemd\nsudoers: files sss\n"
	for _, tc := range []struct {
		name, source string
		only         bool
	}{
		{"files", localNSS, true},
		{"compat", "passwd: compat\ngroup: compat\n", true},
		{"unconfigured LDAP", localNSS + "sudoers: files ldap", true},
		{"unconfigured SSSD", withSSS, true},
		{"unknown source", localNSS + "sudoers: files external", false},
		{"mixed identity sources", localNSS + "initgroups: files nis", false},
		{"duplicate", localNSS + "sudoers: files sss\nsudoers: files", false},
		{"missing sources", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := sudoFiles()
			m.files["/etc/nsswitch.conf"] = tc.source
			only, reason := localSudoGrant(m, "1001", localStatus)
			assert.Equal(t, tc.only, only, reason)
		})
	}
	for _, p := range []string{"/etc/sssd/sssd.conf", "/var/lib/sss/pipes/sudo", "/etc/sssd/conf.d"} {
		t.Run(p, func(t *testing.T) {
			m := sudoFiles()
			m.files["/etc/nsswitch.conf"] = withSSS
			m.status[p] = statusUnreadable
			m.dirs[p] = []string{"domain.conf"}
			only, _ := localSudoGrant(m, "1001", localStatus)
			assert.False(t, only)
		})
	}
}

func TestLocalSudoIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, groups, status string
		only                 bool
	}{
		{"primary", "alpacon:x:100:\n", strings.Replace(localStatus, "100 42", "100", 1), true},
		{"supplementary", "alpacon:x:42:alice\nusers:x:100:\n", localStatus, true},
		{"other member", "alpacon:x:45:bob\n", localStatus, false},
		{"supplementary admin", "alpacon:x:42:alice\nsudo:x:27:alice\n", localStatus, false},
		{"primary admin", "alpacon:x:42:alice\nsudo:x:100:\n", localStatus, false},
		{"other admin group", "alpacon:x:42:alice\nusers:x:100:\nsudo:x:27:\n", localStatus, true},
		{"retained process group", "alpacon:x:42:alice\nsudo:x:27:\n", strings.Replace(localStatus, "100 42", "100 42 27", 1), false},
		{"missing groups", "alpacon:x:42:alice\n", "Uid: 1001 0 0 0\n", false},
		{"different uid", "alpacon:x:42:alice\n", strings.Replace(localStatus, "1001", "1002", 1), false},
		{"bad group", "alpacon:x:42:alice\ninvalid\n", localStatus, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := sudoFiles()
			m.files["/etc/group"] = tc.groups
			only, reason := localSudoGrant(m, "1001", tc.status)
			assert.Equal(t, tc.only, only, reason)
		})
	}
}

func TestLocalSudoFreshPolicy(t *testing.T) {
	m := sudoFiles()
	check := func(want bool) {
		t.Helper()
		only, reason := localSudoGrant(m, "1001", localStatus)
		require.Equal(t, want, only, reason)
	}
	for _, fragment := range []string{packageGrant, packageTimeout + packageGrant, packageTimeout + packageTarget + packageGrant, packageTimeout + packageTarget + packageNoninteractive + packageGrant} {
		m.files[packagePath] = fragment
		check(true)
		m.files[packagePath] += "# edited\n"
		check(false)
		m.files[packagePath] = fragment
	}
	m.dirs["/etc/sudoers.d"] = append(m.dirs["/etc/sudoers.d"], "local")
	m.files["/etc/sudoers.d/local"] = "#include ../policy\n"
	check(false)
	m.files["/etc/sudoers.d/local"] = "#include /etc/policy\n"
	m.files["/etc/policy"] = "bob ALL=(ALL) ALL\n"
	check(true)
	m.files["/etc/policy"] = "alice ALL=(ALL) ALL\n"
	check(false)
	m.files["/etc/policy"] = ""
	check(true)
	for _, p := range []string{"/etc/policy", packagePath, sudoersPath, sudoConfPath, "/etc/passwd", "/etc/group", "/etc/nsswitch.conf"} {
		m.status[p] = statusUnreadable
		check(false)
		delete(m.status, p)
	}
	m.files[sudoersRSPath] = ""
	check(false)
	delete(m.files, sudoersRSPath)
	m.files[sudoConfPath] = "Plugin sudoers_policy sudoers.so sudoers_file=/etc/other\n"
	check(false)
	delete(m.files, sudoConfPath)
	m.files[sudoersPath] = "root ALL=(ALL) ALL\n"
	check(false)
}

type accountFilesOnly struct {
	mapSource
	t *testing.T
}

func (m accountFilesOnly) load(ctx context.Context, p string) loaded {
	require.Contains(m.t, []string{"/etc/passwd", "/etc/group"}, p)
	return m.mapSource.load(ctx, p)
}
func TestLocalSudoNonmemberSkipsPolicy(t *testing.T) {
	m := sudoFiles()
	m.files["/etc/group"] = "other:x:42:alice\n"
	only, _ := localSudoGrant(accountFilesOnly{m, t}, "1001", localStatus)
	assert.False(t, only)
}

func TestLocalSudoRocky(t *testing.T) {
	m := sudoFiles()
	m.files["/etc/nsswitch.conf"] = "passwd: sss files systemd\ngroup: sss files systemd\nsudoers: files sss\n"
	m.files[sudoersPath] = "Defaults match_group_by_gid\nDefaults always_query_group_plugin\n%wheel ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n"
	m.files[sudoConfPath] = "Plugin sudoers_policy sudoers.so\nPlugin sudoers_io sudoers.so\nPlugin sudoers_audit sudoers.so\nSet disable_coredump false\n"
	only, reason := localSudoGrant(m, "1001", localStatus)
	assert.True(t, only, reason)
	delete(m.files, sudoConfPath)
	only, reason = localSudoGrant(m, "1001", localStatus)
	assert.True(t, only, reason)
	m.files["/etc/group"] += "wheel:x:10:alice\n"
	only, _ = localSudoGrant(m, "1001", localStatus)
	assert.False(t, only)
}

func TestLocalSudoGroupSource(t *testing.T) {
	for _, source := range []string{"static", "dynamic", "adaptive"} {
		m := sudoFiles()
		m.files[sudoConfPath] = "Set group_source " + source + "\n"
		only, reason := localSudoGrant(m, "1001", localStatus)
		assert.True(t, only, reason)
		only, _ = localSudoGrant(m, "1001", strings.Replace(localStatus, "100 42", "100 42 27", 1))
		assert.False(t, only)
	}
}

func TestLocalSudoConfiguredSource(t *testing.T) {
	for _, tc := range []struct{ source, path string }{
		{"sss", "/etc/sssd/sssd.conf"},
		{"ldap", "/etc/sudo-ldap.conf"},
		{"ldap", "/etc/ldap.conf"},
	} {
		m := sudoFiles()
		m.files["/etc/nsswitch.conf"] += "sudoers: files " + tc.source + "\n"
		m.files[tc.path] = "configured"
		only, _ := localSudoGrant(m, "1001", localStatus)
		assert.False(t, only)
	}
}

func TestLocalSudoUnresolvedGroups(t *testing.T) {
	for _, tc := range []struct{ name, status, passwd string }{
		{"process supplementary", localStatus[:len(localStatus)-1] + " 4001\n", ""},
		{"process primary", strings.Replace(localStatus, "Gid:\t100", "Gid:\t4001", 1), ""},
		{"account primary", localStatus, "alice:x:1001:4001::/home/alice:/bin/bash\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := sudoFiles()
			if tc.passwd != "" {
				m.files["/etc/passwd"] = tc.passwd
			}
			m.files[sudoersPath] += "%hostadmins ALL=(ALL) ALL\n"
			only, _ := localSudoGrant(m, "1001", tc.status)
			assert.False(t, only)
		})
	}
}

func TestLocalSudoSystemdMembership(t *testing.T) {
	for _, dir := range []string{"/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/lib/userdb", "/run/systemd/userdb"} {
		t.Run(dir, func(t *testing.T) {
			m := sudoFiles()
			m.files[sudoersPath] += "%hostadmins ALL=(ALL) ALL\n"
			m.dirs[dir] = []string{"alice:hostadmins.membership"}
			if dir == "/run/systemd/userdb" {
				m.dirs[dir] = []string{"io.example.Directory"}
			}
			only, _ := localSudoGrant(m, "1001", localStatus)
			assert.False(t, only)
		})
	}
}

func TestLocalSudoNSSActions(t *testing.T) {
	for _, tc := range []struct {
		group string
		only  bool
	}{
		{"files [SUCCESS=merge] systemd", true},
		{"files [NOTFOUND=continue UNAVAIL=return] systemd", true},
		{"files [!UNAVAIL=return] systemd", true},
		{"files [SUCCESS=merge] ldap", false},
		{"files [SUCCESS=merge] sss", false},
		{"files [SUCCESS=unknown] systemd", false},
		{"files [SUCCESS=merge systemd", false},
		{"files [SUCCESS=merge]", false},
		{"[SUCCESS=merge] files", false},
	} {
		t.Run(tc.group, func(t *testing.T) {
			m := sudoFiles()
			m.files["/etc/nsswitch.conf"] = "passwd: files\ngroup: " + tc.group + "\n"
			m.files["/etc/sssd/sssd.conf"] = "configured"
			only, reason := localSudoGrant(m, "1001", localStatus)
			assert.Equal(t, tc.only, only, reason)
		})
	}
}

func TestLocalSudoHardenedPolicy(t *testing.T) {
	for _, tc := range []struct {
		line string
		only bool
	}{
		{"Defaults logfile=\"/var/log/sudo.log\"", true},
		{"Defaults log_input,log_output,!log_passwords", true},
		{"Defaults use_pty, requiretty, lecture=always,passwd_tries=3", true},
		{"Defaults timestamp_timeout=5, timestamp_type=tty,passwd_timeout=1", true},
		{"Defaults:%sudo env_keep += \"LANG LC_*\", mail_badpass", true},
		{"Defaults env_delete += \"FOO BAR\", secure_path=/usr/bin:/bin", true},
		{"Defaults log_servers=\"server:1234\",log_year,mail_always", true},
		{"Defaults log_unknown_flag", false},
		{"Defaults log_input,!authenticate", false},
		{"Defaults env_reset, rootpw", false},
		{"Defaults runaspw", false},
		{"Defaults sudoers_locale=C", false},
		{"Defaults group_plugin=custom.so", false},
		{"Host_Alias SERVERS = web, db", true},
		{"Cmnd_Alias SHOW = /bin/cat, /usr/bin/less", true},
		{"Host_Alias SERVERS = web\nCmnd_Alias SHOW = /bin/cat\nbob SERVERS=(root) SHOW", true},
		{"alice SERVERS=(root) SHOW", false},
		{"bob ALL=(root) /usr/bin/env VAR=value", true},
		{"bob ALL=(root) /usr/bin/env VAR\\=value", true},
		{"alice ALL=(root) /usr/bin/env VAR=value", false},
		{"bob,alice ALL=(root) /usr/bin/env VAR=value", false},
	} {
		t.Run(tc.line, func(t *testing.T) {
			m := sudoFiles()
			m.files[sudoersPath] += tc.line + "\n"
			only, reason := localSudoGrant(m, "1001", localStatus)
			assert.Equal(t, tc.only, only, reason)
		})
	}
	m := sudoFiles()
	m.files[sudoersPath] = "#includedir /etc/sudoers.d/\n"
	only, reason := localSudoGrant(m, "1001", localStatus)
	assert.True(t, only, reason)
}

func TestOnlyAlpaconSudoGrantPeer(t *testing.T) {
	// Exercise the actual procfs reader with a mismatched identity.
	only, reason := OnlyAlpaconSudoGrant(os.Getpid(), "4294967295")
	assert.False(t, only)
	assert.Equal(t, "unconfirmed invoking account", reason)
}

func TestOnlyAlpaconSudoGrantFilesystem(t *testing.T) {
	root := t.TempDir()
	for path, data := range sudoFiles().files {
		name := filepath.Join(root, path)
		require.NoError(t, os.MkdirAll(filepath.Dir(name), 0755))
		require.NoError(t, os.WriteFile(name, []byte(data), 0644))
	}
	src := sudoSystemFiles{systemFiles{readerFor(t, root, nil)}}
	check := func(want bool) {
		t.Helper()
		only, reason := localSudoGrant(src, "1001", localStatus)
		assert.Equal(t, want, only, reason)
	}
	check(true)
	for _, mode := range []os.FileMode{0664, 0646} {
		require.NoError(t, os.Chmod(filepath.Join(root, sudoersPath), mode))
		check(false)
	}
	require.NoError(t, os.Chmod(filepath.Join(root, sudoersPath), 0644))
	ns := filepath.Join(root, "etc/nsswitch.conf")
	target := "/etc/authselect/nsswitch.conf"
	require.NoError(t, os.Mkdir(filepath.Join(root, "etc/authselect"), 0755))
	require.NoError(t, os.Rename(ns, filepath.Join(root, target)))
	require.NoError(t, os.Symlink(target, ns))
	check(true)
	require.NoError(t, os.Chmod(filepath.Join(root, target), 0664))
	check(false)
	require.NoError(t, os.Remove(ns))
	require.NoError(t, os.Symlink("/etc/group", ns))
	check(false)
}

func TestLocalSudoTumbleweed(t *testing.T) {
	m := sudoFiles()
	m.files["/usr/lib/os-release"] = "ID=\"opensuse-tumbleweed\"\n"
	m.files["/usr/etc/nsswitch.conf"] = "passwd: compat systemd\ngroup: compat [SUCCESS=merge] systemd\n"
	delete(m.files, "/etc/nsswitch.conf")
	delete(m.files, sudoersPath)
	m.files["/usr/etc/sudoers"] = "Defaults!/usr/sbin/visudo env_keep += \"EDITOR VISUAL\"\nDefaults targetpw\nALL ALL=(ALL) ALL\n@includedir /usr/etc/sudoers.d\n@includedir /etc/sudoers.d\n"
	m.dirs["/usr/etc/sudoers.d"] = []string{}
	check := func(want bool) {
		t.Helper()
		only, reason := localSudoGrant(m, "1001", localStatus)
		assert.Equal(t, want, only, reason)
	}
	check(true)
	m.files[sudoersPath] = localPolicy + "alice ALL=(ALL) ALL\n"
	check(false)
	delete(m.files, sudoersPath)
	for _, path := range []string{sudoersPath, sudoConfPath, "/etc/nsswitch.conf"} {
		m.status[path] = statusUnreadable
		check(false)
		delete(m.status, path)
	}
	m.files["/usr/etc/sudo.conf"] = "Plugin custom_policy custom.so"
	check(false)
	delete(m.files, "/usr/etc/sudo.conf")
	m.dirs["/usr/etc/sudoers.d"] = []string{"host"}
	m.files["/usr/etc/sudoers.d/host"] = "alice ALL=(ALL) ALL"
	check(false)
}

func TestLocalSudoSystemdBuiltins(t *testing.T) {
	m := sudoFiles()
	m.dirs["/run/systemd/userdb"] = []string{"io.systemd.DynamicUser", "io.systemd.NameServiceSwitch", "io.systemd.Multiplexer", "io.systemd.DropIn"}
	only, reason := localSudoGrant(m, "1001", localStatus)
	assert.True(t, only, reason)
	m.dirs["/etc/userdb"] = []string{"alice:hostadmins.membership"}
	only, _ = localSudoGrant(m, "1001", localStatus)
	assert.False(t, only)
}

func TestLocalSudoVendorIncludeBase(t *testing.T) {
	m := sudoFiles()
	m.files["/usr/lib/os-release"] = "ID=opensuse-tumbleweed\n"
	delete(m.files, sudoersPath)
	m.files["/usr/etc/sudoers"] = localPolicy + "@include local-policy\n"
	m.files["/etc/local-policy"] = "root ALL=(ALL) ALL\n"
	m.files["/usr/etc/local-policy"] = "alice ALL=(ALL) ALL\n"
	only, _ := localSudoGrant(m, "1001", localStatus)
	assert.False(t, only)
}
