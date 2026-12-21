package exposure

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const localStatus = "Uid:\t1001 0 0 0\nGid:\t100 0 0 0\nGroups:\t100 42\n"
const localNSS = "passwd: files systemd\ngroup: files systemd\n"
const localPolicy = "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n"

func (m mapSource) absent(path string) bool {
	return m.load(context.Background(), path).status == statusAbsent
}

func (m mapSource) sssdDirClear(path string, _ passwdEntry, names ...string) bool {
	if len(names) == 0 {
		return len(m.dirs[path]) == 0 && m.status[path] == ""
	}
	for _, name := range names {
		if !m.absent(filepath.Join(path, name)) {
			return false
		}
	}
	return true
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

const (
	onlyGrant      = "only the Alpacon grant"
	sssdOnlyGrant  = "only the Alpacon grant with SSSD unconfigured"
	hostGrant      = "possible host grant"
	externalSource = "possible external policy or account source"
)

func checkLocalGrant(t *testing.T, src sudoSource, status, want string) {
	t.Helper()
	only, reason := localSudoGrant(src, "1001", status)
	assert.Equal(t, want, reason)
	assert.Equal(t, want == onlyGrant || want == sssdOnlyGrant, only)
}

func TestLocalSudoPolicy(t *testing.T) {
	const suse = "Defaults targetpw # stock\nALL   ALL=(ALL) ALL # stock\n"
	for _, tc := range []struct {
		name, policy string
		reason       string
	}{
		{"package only", "", onlyGrant},
		{"unrelated", "bob ALL=(ALL) ALL", onlyGrant},
		{"other user list", "bob,carol ALL=(ALL) ALL", onlyGrant},
		{"user", "alice ALL=(ALL) ALL", hostGrant},
		{"other host and runas", "alice remote=(backup) /usr/bin/id", hostGrant},
		{"case", "Alice ALL=(ALL) ALL", hostGrant},
		{"group", "%users ALL=(ALL) ALL", hostGrant},
		{"second package group", "%alpacon ALL=(ALL) ALL", hostGrant},
		{"user list", "bob, alice ALL=(ALL) ALL", hostGrant},
		{"all", "ALL ALL=(ALL) ALL", "host grants sudo to all users"},
		{"nopasswd", "alice ALL=(ALL) NOPASSWD: /usr/bin/id", hostGrant},
		{"alias", "User_Alias OPS = alice, bob\nOPS ALL=(ALL) ALL", "unresolved sudoers subjects"},
		{"netgroup", "+ops ALL=(ALL) ALL", "unresolved sudoers subjects"},
		{"negation", "ALL,!alice ALL=(ALL) ALL", "unresolved sudoers subjects"},
		{"numeric", "#1001 ALL=(ALL) ALL", "unresolved sudoers subjects"},
		{"numeric group", "%#42 ALL=(ALL) ALL", "unresolved sudoers subjects"},
		{"invalid", "not a rule", "malformed sudoers rule"},
		{"malformed defaults", "Defaults not a valid setting", "custom sudo defaults"},
		{"unrecognized include", `#include"/etc/local"`, "incomplete sudoers files"},
		{"dangling continuation", "bob ALL=(ALL) ALL\\", "incomplete sudoers files"},
		{"invalid defaults", "Defaults = ", "custom sudo defaults"},
		{"bad include", "#include /etc/missing", "incomplete sudoers files"},
		{"bad include directory", "@includedir /etc/missing", "incomplete sudoers files"},
		{"recursive include", "@include /etc/sudoers", "incomplete sudoers files"},
		{"stock target password", suse, onlyGrant},
		{"host target password off", suse + "Defaults !targetpw", "custom sudo defaults"},
		{"group target password off", suse + "Defaults:%alpacon !targetpw", "custom sudo defaults"},
		{"user target password off", suse + "Defaults:alice !targetpw", "custom sudo defaults"},
		{"other target password off", suse + "Defaults:bob !targetpw", "custom sudo defaults"},
		{"duplicate default", suse + "Defaults targetpw", "custom sudo defaults"},
		{"combined default", suse + "Defaults env_reset,targetpw", "custom sudo defaults"},
		{"separate setting", suse + "Defaults:%wheel rootpw", "custom sudo defaults"},
		{"additional setting", suse + "Defaults:other !runaspw", "custom sudo defaults"},
		{"custom prompt", suse + "Defaults passprompt=targetpw", onlyGrant},
		{"standalone setting", "Defaults targetpw", "custom sudo defaults"},
		{"host passwordless", "Defaults targetpw\nALL ALL=(ALL) NOPASSWD: ALL", hostGrant},
		{"additional grant", suse + "alice ALL=(ALL) /usr/bin/id", hostGrant},
		{"duplicate grant", suse + "ALL ALL=(ALL) ALL", hostGrant},
		{"line limit", strings.Repeat("a", maxLineBytes+1), "incomplete sudoers files"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := sudoFiles()
			m.files["/usr/lib/os-release"] = "ID=opensuse-leap\n"
			m.files[sudoersPath] += tc.policy + "\n"
			checkLocalGrant(t, m, localStatus, tc.reason)
		})
	}
}

func TestLocalSudoPolicyLines(t *testing.T) {
	for i, tc := range []struct{ line, reason string }{
		{"bob ALL=(root) /usr/local/bin/rootpw-check", onlyGrant},
		{"alice ALL=(root) /usr/local/bin/rootpw-check", hostGrant},
		{"targetpw_admin ALL=(root) /usr/bin/id", onlyGrant},
		{"Cmnd_Alias REPORT = /usr/local/bin/runaspw-report", onlyGrant},
		{"bob ALL=(root) /usr/bin/echo case_insensitive_group", onlyGrant},
		{"Defaults rootpw", "custom sudo defaults"},
		{"Defaults:bob rootpw", "custom sudo defaults"},
		{"Defaults passprompt=\"Enter rootpw here\"", onlyGrant},
		{"Defaults:targetpw_admin use_pty", onlyGrant},
		{"Defaults!/usr/local/bin/rootpw-check use_pty\nbob ALL=(root) /usr/local/bin/rootpw-check", onlyGrant},
		{"Defaults!/usr/local/bin/rootpw-check use_pty\nalice ALL=(root) /usr/local/bin/rootpw-check", hostGrant},
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			m := sudoFiles()
			m.files[sudoersPath] += tc.line + "\n"
			checkLocalGrant(t, m, localStatus, tc.reason)
		})
	}
}

func TestLocalSudoDefaultsSettings(t *testing.T) {
	for _, name := range []string{"targetpw", "rootpw", "runaspw", "case_insensitive_group"} {
		t.Run(name, func(t *testing.T) {
			m := sudoFiles()
			m.files[sudoersPath] += "@include /etc/local-policy\n"
			for _, binding := range []string{"", ":alice", "@host", "!/usr/bin/id", ">root"} {
				for _, prefix := range []string{"", "!", "use_pty,", "use_pty,!"} {
					line := "Defaults" + binding + " " + prefix + name
					assert.False(t, knownSudoDefaults(line), line)
					m.files["/etc/local-policy"] = line + "\n"
					checkLocalGrant(t, m, localStatus, "custom sudo defaults")
				}
			}
		})
	}
}

func TestLocalSudoIncludedDefaults(t *testing.T) {
	const path = "/etc/local-policy"
	m := sudoFiles()
	m.files[sudoersPath] += "@include " + path + "\n"
	m.files[path] = "Defaults rootpw\n"
	checkLocalGrant(t, m, localStatus, "custom sudo defaults")

	m.files[path] = "Defaults:bob passprompt=\"Enter password\", \\\nrootpw\n"
	files := &localPolicyFiles{systemSource: m}
	r := sudoReader{src: files, pol: &sudoPolicy{global: reasonSet{}}, walker: includeWalker{src: files}}
	r.file(path, 0, true)
	assert.Equal(t, []sudoLine{{source: path, text: "Defaults:bob passprompt=\"Enter password\", rootpw"}}, r.lines)
	checkLocalGrant(t, m, localStatus, "incomplete sudoers files")
}

func TestLocalSudoSources(t *testing.T) {
	const policySSS = localNSS + "sudoers: files sss\n"
	for _, tc := range []struct {
		name, source string
		want         string
	}{
		{"files", localNSS, onlyGrant},
		{"compat", "passwd: compat\ngroup: compat\n", onlyGrant},
		{"unconfigured LDAP", localNSS + "sudoers: files ldap", onlyGrant},
		{"SSSD policy only", policySSS, onlyGrant},
		{"SSSD passwd", "passwd: sss files\ngroup: files\n", sssdOnlyGrant},
		{"SSSD group", "passwd: files\ngroup: files sss\n", sssdOnlyGrant},
		{"SSSD initgroups", localNSS + "initgroups: files sss\n", sssdOnlyGrant},
		{"SSSD identity and policy", policySSS + "initgroups: sss files\n", sssdOnlyGrant},
		{"unknown source", localNSS + "sudoers: files external", externalSource},
		{"mixed identity sources", localNSS + "initgroups: files nis", externalSource},
		{"duplicate", localNSS + "sudoers: files sss\nsudoers: files", externalSource},
		{"missing sources", "", externalSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := sudoFiles()
			m.files["/etc/nsswitch.conf"] = tc.source
			checkLocalGrant(t, m, localStatus, tc.want)
		})
	}
	for _, p := range []string{
		"/etc/sssd/sssd.conf", "/etc/sssd/conf.d", "/usr/etc/sssd/sssd.conf",
		"/var/lib/sss/pipes/sudo", "/var/lib/sss/pipes/nss",
	} {
		t.Run(p, func(t *testing.T) {
			m := sudoFiles()
			m.files["/etc/nsswitch.conf"] = policySSS
			m.status[p] = statusUnreadable
			checkLocalGrant(t, m, localStatus, externalSource)
			m.files[nsswitchPath] = "passwd: files sss\ngroup: files sss\n"
			checkLocalGrant(t, m, localStatus, externalSource)
		})
	}
}

func TestLocalSudoSSSDCache(t *testing.T) {
	const cache = "/var/lib/sss/mc"
	for _, tc := range []struct{ name, nss, want string }{
		{"identity", "passwd: files\ngroup: files sss\n", sssdOnlyGrant},
		{"policy only", localNSS + "sudoers: files sss\n", onlyGrant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forBothWalks(t, func(t *testing.T) {
				root := t.TempDir()
				dir := filepath.Join(root, cache)
				require.NoError(t, os.MkdirAll(dir, 0755))
				require.NoError(t, os.Chmod(dir, 0775))
				var st unix.Stat_t
				require.NoError(t, unix.Stat(dir, &st))
				gid := strconv.FormatUint(uint64(st.Gid), 10)

				m := sudoFiles()
				m.files[nsswitchPath] = tc.nss
				m.files["/etc/passwd"] += "sssd:x:997:" + gid + ":SSSD:/:/sbin/nologin\n"
				m.files["/etc/group"] = "alpacon:x:42:alice\nusers:x:100:\nsssd:x:" + gid + ":alice\n"
				for path, data := range m.files {
					name := filepath.Join(root, path)
					require.NoError(t, os.MkdirAll(filepath.Dir(name), 0755))
					require.NoError(t, os.WriteFile(name, []byte(data), 0644))
				}
				owners := map[string]uint32{cache: 997, cache + "/notes": 1001}
				src := sudoSystemFiles{systemFiles{readerFor(t, root, owners)}}
				checkLocalGrant(t, src, localStatus, tc.want)
				require.NoError(t, os.WriteFile(filepath.Join(dir, "notes"), []byte("text"), 0644))
				checkLocalGrant(t, src, localStatus, tc.want)
				for _, name := range []string{"passwd", "group", "initgroups", "sid"} {
					path := filepath.Join(dir, name)
					require.NoError(t, os.WriteFile(path, []byte("cache"), 0644))
					for _, uid := range []uint32{0, 997, 1001} {
						owners[cache+"/"+name] = uid
						checkLocalGrant(t, src, localStatus, tc.want)
					}
					require.NoError(t, os.Remove(path))
				}
				require.NoError(t, os.Symlink("missing", filepath.Join(dir, "initgroups")))
				require.NoError(t, os.Mkdir(filepath.Join(dir, "sid"), 0755))
				checkLocalGrant(t, src, localStatus, tc.want)
			})
		})
	}
}

func TestLocalSudoSSSD(t *testing.T) {
	const policySSS = localNSS + "sudoers: files sss\n"
	forBothWalks(t, func(t *testing.T) {
		root := t.TempDir()
		owners := map[string]uint32{
			"/etc/sssd": 997, "/etc/sssd/conf.d": 997,
			"/var/lib/sss/pipes": 997,
		}
		for dir := range owners {
			require.NoError(t, os.MkdirAll(filepath.Join(root, dir), 0755))
		}
		write := func(path, data string) {
			t.Helper()
			name := filepath.Join(root, path)
			require.NoError(t, os.MkdirAll(filepath.Dir(name), 0755))
			require.NoError(t, os.WriteFile(name, []byte(data), 0644))
		}
		m := sudoFiles()
		m.files[nsswitchPath] = policySSS
		m.files["/etc/passwd"] += "sssd:x:997:996:SSSD:/:/sbin/nologin\n"
		for path, data := range m.files {
			write(path, data)
		}
		src := sudoSystemFiles{systemFiles{readerFor(t, root, owners)}}
		check := func(want string) {
			t.Helper()
			checkLocalGrant(t, src, localStatus, want)
		}
		chmod := func(path string, mode os.FileMode) {
			t.Helper()
			require.NoError(t, os.Chmod(filepath.Join(root, path), mode))
		}

		for _, dir := range []string{"/etc/sssd", "/etc/sssd/conf.d", "/var/lib/sss/pipes"} {
			for _, tc := range []struct {
				mode os.FileMode
				want string
			}{{0711, onlyGrant}, {0750, onlyGrant}, {0770, externalSource}, {0702, externalSource}} {
				chmod(dir, tc.mode)
				check(tc.want)
			}
			chmod(dir, 0755)
		}
		chmod("/etc/sssd", 0700)
		chmod("/etc/sssd/conf.d", 0711)
		check(onlyGrant)
		for _, path := range []string{
			"/etc/sssd/sssd.conf", "/etc/sssd/conf.d/domain.conf", "/etc/sssd/conf.d/.tmp",
		} {
			write(path, "")
			check(externalSource)
			assert.Equal(t, statusRejected, src.load(context.Background(), path).status)
			require.NoError(t, os.Remove(filepath.Join(root, path)))
			check(onlyGrant)
		}

		const vendor = "/usr/etc/sssd"
		write(vendor+"/sssd.conf", "[sssd]\n")
		check(externalSource)
		require.NoError(t, os.Remove(filepath.Join(root, vendor, "sssd.conf")))
		check(onlyGrant)
		for _, uid := range []uint32{997, 1001} {
			owners[vendor] = uid
			check(externalSource)
		}
		delete(owners, vendor)
		check(onlyGrant)

		write(sudoersPath, localPolicy+"alice ALL=(ALL) ALL\n")
		check(hostGrant)
		write(sudoersPath, localPolicy)
		write(nsswitchPath, localNSS+"sudoers: sss\n")
		check(externalSource)
		write(nsswitchPath, policySSS)

		owners["/var/lib"] = 997
		check(externalSource)
		delete(owners, "/var/lib")
		owners["/etc/sssd"] = 998
		check(externalSource)
		owners["/etc/sssd"] = 997
		pw := m.files["/etc/passwd"]
		write("/etc/passwd", pw+"other:x:997:996::/:/sbin/nologin\n")
		check(externalSource)
		write("/etc/passwd", strings.Replace(pw, ":997:", ":1000:", 1))
		for dir := range owners {
			owners[dir] = 1000
		}
		check(externalSource)

		clear(owners)
		check(onlyGrant)
		config := filepath.Join(root, "etc/sssd")
		require.NoError(t, os.Symlink("missing", filepath.Join(config, "sssd.conf")))
		check(externalSource)
		require.NoError(t, os.Remove(filepath.Join(config, "sssd.conf")))
		require.NoError(t, os.Rename(config, config+".real"))
		require.NoError(t, os.Symlink("sssd.real", config))
		check(externalSource)
	})
}

func TestLocalSudoIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, groups, status string
		reason               string
	}{
		{"primary", "alpacon:x:100:\n", strings.Replace(localStatus, "100 42", "100", 1), onlyGrant},
		{"supplementary", "alpacon:x:42:alice\nusers:x:100:\n", localStatus, onlyGrant},
		{"other member", "alpacon:x:45:bob\nother:x:42:alice\nusers:x:100:\n", localStatus, SudoNonMember},
		{"supplementary admin", "alpacon:x:42:alice\nusers:x:100:\nsudo:x:27:alice\n", localStatus, hostGrant},
		{"primary admin", "alpacon:x:42:alice\nsudo:x:100:\n", localStatus, hostGrant},
		{"other admin group", "alpacon:x:42:alice\nusers:x:100:\nsudo:x:27:\n", localStatus, onlyGrant},
		{"retained process group", "alpacon:x:42:alice\nusers:x:100:\nsudo:x:27:\n", strings.Replace(localStatus, "100 42", "100 42 27", 1), hostGrant},
		{"missing groups", "alpacon:x:42:alice\nusers:x:100:\n", "Uid: 1001 0 0 0\n", "unconfirmed invoking account"},
		{"different uid", "alpacon:x:42:alice\nusers:x:100:\n", strings.Replace(localStatus, "1001", "1002", 1), "unconfirmed invoking account"},
		{"bad group", "alpacon:x:42:alice\nusers:x:100:\ninvalid\n", localStatus, "incomplete local accounts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := sudoFiles()
			m.files["/etc/group"] = tc.groups
			checkLocalGrant(t, m, tc.status, tc.reason)
		})
	}
}

func unreadableReason(path string) string {
	switch path {
	case "/etc/passwd", "/etc/group":
		return "incomplete local account files"
	case nsswitchPath:
		return externalSource
	case sudoConfPath:
		return "unreadable sudo configuration"
	default:
		return "incomplete sudoers files"
	}
}

func TestLocalSudoFreshPolicy(t *testing.T) {
	m := sudoFiles()
	check := func(want string) {
		t.Helper()
		checkLocalGrant(t, m, localStatus, want)
	}
	for _, fragment := range []string{packageGrant, packageTimeout + packageGrant, packageTimeout + packageTarget + packageGrant, packageTimeout + packageTarget + packageNoninteractive + packageGrant} {
		m.files[packagePath] = fragment
		check(onlyGrant)
		m.files[packagePath] += "# edited\n"
		check("missing or edited Alpacon fragment")
		m.files[packagePath] = fragment
	}
	m.dirs["/etc/sudoers.d"] = append(m.dirs["/etc/sudoers.d"], "local")
	m.files["/etc/sudoers.d/local"] = "#include ../policy\n"
	check("incomplete sudoers files")
	m.files["/etc/sudoers.d/local"] = "#include /etc/policy\n"
	m.files["/etc/policy"] = "bob ALL=(ALL) ALL\n"
	check(onlyGrant)
	m.files["/etc/policy"] = "alice ALL=(ALL) ALL\n"
	check(hostGrant)
	m.files["/etc/policy"] = ""
	check(onlyGrant)
	for _, p := range []string{"/etc/policy", packagePath, sudoersPath, sudoConfPath, "/etc/passwd", "/etc/group", "/etc/nsswitch.conf"} {
		m.status[p] = statusUnreadable
		check(unreadableReason(p))
		delete(m.status, p)
	}
	m.files[sudoersRSPath] = ""
	check("possible alternate sudoers file")
	delete(m.files, sudoersRSPath)
	m.files[sudoConfPath] = "Plugin sudoers_policy sudoers.so sudoers_file=/etc/other\n"
	check("custom sudo configuration")
	delete(m.files, sudoConfPath)
	m.files[sudoersPath] = "root ALL=(ALL) ALL\n"
	check("missing or edited Alpacon fragment")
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
	m.files["/etc/group"] = "other:x:42:alice\nusers:x:100:\n"
	checkLocalGrant(t, accountFilesOnly{m, t}, localStatus, SudoNonMember)
}

func TestLocalSudoRockySSSDIdentity(t *testing.T) {
	m := sudoFiles()
	m.files["/etc/nsswitch.conf"] = "passwd: files sss systemd\ngroup: files sss systemd\n"
	m.files[sudoersPath] = "Defaults match_group_by_gid\nDefaults always_query_group_plugin\n%wheel ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n"
	m.files[sudoConfPath] = "Plugin sudoers_policy sudoers.so\nPlugin sudoers_io sudoers.so\nPlugin sudoers_audit sudoers.so\nSet disable_coredump false\n"
	checkLocalGrant(t, m, localStatus, sssdOnlyGrant)
	m.files["/etc/group"] += "wheel:x:10:alice\n"
	checkLocalGrant(t, m, localStatus, hostGrant)
}

func TestLocalSudoRockyPreset(t *testing.T) {
	forBothWalks(t, func(t *testing.T) {
		root := t.TempDir()
		m := sudoFiles()
		m.files[nsswitchPath] = "passwd: files sss systemd\ngroup: files sss systemd\n"
		m.files["/etc/passwd"] += "sssd:x:997:996:SSSD:/:/sbin/nologin\n"
		for path, data := range m.files {
			name := filepath.Join(root, path)
			require.NoError(t, os.MkdirAll(filepath.Dir(name), 0755))
			require.NoError(t, os.WriteFile(name, []byte(data), 0644))
		}
		const pipes = "/var/lib/sss/pipes"
		owners := map[string]uint32{"/etc/sssd": 997, "/etc/sssd/conf.d": 997, pipes: 997}
		for path := range owners {
			require.NoError(t, os.MkdirAll(filepath.Join(root, path), 0755))
		}
		wants := filepath.Join(root, "etc/systemd/system/multi-user.target.wants")
		require.NoError(t, os.MkdirAll(wants, 0755))
		require.NoError(t, os.Symlink("/usr/lib/systemd/system/sssd.service", filepath.Join(wants, "sssd.service")))
		src := sudoSystemFiles{systemFiles{readerFor(t, root, owners)}}
		t.Run("enabled only", func(t *testing.T) {
			checkLocalGrant(t, src, localStatus, sssdOnlyGrant)
		})
		for _, path := range []string{"/etc/sssd/sssd.conf", "/etc/sssd/conf.d/domain.conf", "/usr/etc/sssd/sssd.conf"} {
			name := filepath.Join(root, path)
			require.NoError(t, os.MkdirAll(filepath.Dir(name), 0755))
			require.NoError(t, os.WriteFile(name, []byte("[sssd]\n"), 0600))
			checkLocalGrant(t, src, localStatus, externalSource)
			require.NoError(t, os.Remove(name))
		}
		dir, err := os.Open(filepath.Join(root, pipes))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, dir.Close()) })
		for _, name := range []string{"nss", "sudo"} {
			t.Run(name, func(t *testing.T) {
				// Keep the socket name short even under a long test directory.
				addr := &unix.SockaddrUnix{Name: "/proc/self/fd/" + strconv.Itoa(int(dir.Fd())) + "/" + name}
				checkLiveResponder(t, src, addr)

				// Closing the listener leaves the socket on disk.
				path := filepath.Join(root, pipes, name)
				checkLocalGrant(t, src, localStatus, sssdOnlyGrant)
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.WriteFile(path, nil, 0600))
				checkLocalGrant(t, src, localStatus, sssdOnlyGrant)
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Symlink("missing", path))
				checkLocalGrant(t, src, localStatus, externalSource)
				require.NoError(t, os.Remove(path))
			})
		}
	})
}

func checkLiveResponder(t *testing.T, src sudoSource, addr *unix.SockaddrUnix) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	defer func() { require.NoError(t, unix.Close(fd)) }()
	require.NoError(t, unix.Bind(fd, addr))
	require.NoError(t, unix.Listen(fd, 0))
	checkLocalGrant(t, src, localStatus, externalSource)
	// A full listen queue must also defer to the host without waiting.
	checkLocalGrant(t, src, localStatus, externalSource)
	client, _, err := unix.Accept4(fd, unix.SOCK_CLOEXEC)
	require.NoError(t, err)
	require.NoError(t, unix.Close(client))
}

func TestLocalSudoSSSDPolicyOnly(t *testing.T) {
	m := sudoFiles()
	m.files[nsswitchPath] = localNSS + "sudoers: files sss\n"
	m.files[sudoersPath] = "Defaults match_group_by_gid\nDefaults always_query_group_plugin\n%wheel ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n"
	m.files[sudoConfPath] = "Plugin sudoers_policy sudoers.so\nPlugin sudoers_io sudoers.so\nPlugin sudoers_audit sudoers.so\nSet disable_coredump false\n"
	checkLocalGrant(t, m, localStatus, onlyGrant)
	delete(m.files, sudoConfPath)
	checkLocalGrant(t, m, localStatus, onlyGrant)
	m.files["/etc/group"] += "wheel:x:10:alice\n"
	checkLocalGrant(t, m, localStatus, hostGrant)
}

func TestLocalSudoGroupSource(t *testing.T) {
	const supplementary = "Uid:\t1001 0 0 0\nGid:\t100 0 0 0\nGroups:\t100 42 27\n"
	const real = "Uid:\t1001 0 0 0\nGid:\t27 0 0 0\nGroups:\t100 42\n"
	for _, tc := range []struct{ source, wantSupplementary string }{
		{"static", hostGrant},
		{"dynamic", onlyGrant},
		{"adaptive", hostGrant},
	} {
		t.Run(tc.source, func(t *testing.T) {
			m := sudoFiles()
			m.files[sudoConfPath] = "Set group_source " + tc.source + "\n"
			checkLocalGrant(t, m, localStatus, onlyGrant)
			checkLocalGrant(t, m, supplementary, tc.wantSupplementary)
			checkLocalGrant(t, m, real, hostGrant)
		})
	}
}

func TestLocalSudoGroupSourceConfig(t *testing.T) {
	const status = "Uid:\t1001 0 0 0\nGid:\t100 0 0 0\nGroups:\t100 42 27\n"
	const custom = "custom sudo configuration"
	for _, tc := range []struct{ name, config, want string }{
		{"dynamic last", "Set group_source static\nSet group_source dynamic\n", onlyGrant},
		{"static last", "Set group_source dynamic\nSet group_source static\n", hostGrant},
		{"adaptive last", "Set group_source dynamic\nSet group_source adaptive\n", hostGrant},
		{"case variant", "set group_source DYNAMIC\n", custom},
		{"invalid value", "Set group_source unknown\n", custom},
		{"comment", "# C:\\tools\nSet group_source dynamic\n", onlyGrant},
		{"inline comment", "Set group_source dynamic # C:\\tools\n", onlyGrant},
		{"comment only", "# comment\\\nSet group_source dynamic\n", onlyGrant},
		{"continued line", "Plugin approval_plugin approval.so\\\nSet group_source dynamic\n", custom},
		{"continued CRLF", "Plugin approval_plugin approval.so\\\r\nSet group_source dynamic\r\n", custom},
		{"backslash in comment", "Set group_source dynamic # comment\\\n", custom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := sudoFiles()
			m.files[sudoConfPath] = tc.config
			checkLocalGrant(t, m, status, tc.want)
		})
	}
}

func TestLocalSudoDynamicGroupSourceOverride(t *testing.T) {
	m := sudoFiles()
	m.files["/usr/etc/sudo.conf"] = "Set group_source dynamic # vendor default\n"
	const status = "Uid:\t1001 0 0 0\nGid:\t100 0 0 0\nGroups:\t100 42 4001\n"
	checkLocalGrant(t, m, status, onlyGrant)
	m.files[sudoConfPath] = "Set group_source static\n"
	checkLocalGrant(t, m, status, "unresolved account or process group")
}

func TestLocalSudoDynamicGroups(t *testing.T) {
	for _, tc := range []struct{ name, path, data, want string }{
		{"passwd primary", "/etc/passwd", "alice:x:1001:27::/home/alice:/bin/bash\n", hostGrant},
		{"group member", "/etc/group", "alpacon:x:42:alice\nsudo:x:27:alice\nusers:x:100:\n", hostGrant},
		{"process only Alpacon", "/etc/group", "alpacon:x:42:bob\nusers:x:100:\n", SudoNonMember},
		{"external groups", nsswitchPath, "passwd: files\ngroup: files ldap\n", externalSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := sudoFiles()
			m.files[sudoConfPath] = "Set group_source dynamic\n"
			m.files[tc.path] = tc.data
			checkLocalGrant(t, m, localStatus, tc.want)
		})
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
		checkLocalGrant(t, m, localStatus, externalSource)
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
			checkLocalGrant(t, m, tc.status, "unresolved account or process group")
		})
	}
}

func TestLocalSudoSystemdMembership(t *testing.T) {
	for _, dir := range []string{"/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb", "/run/systemd/userdb"} {
		t.Run(dir, func(t *testing.T) {
			m := sudoFiles()
			m.files[sudoersPath] += "%hostadmins ALL=(ALL) ALL\n"
			m.dirs[dir] = []string{"alice:hostadmins.membership"}
			if dir == "/run/systemd/userdb" {
				m.dirs[dir] = []string{"io.example.Directory"}
			}
			checkLocalGrant(t, m, localStatus, externalSource)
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
			if tc.only {
				checkLocalGrant(t, m, localStatus, onlyGrant)
			} else {
				checkLocalGrant(t, m, localStatus, externalSource)
			}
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
			switch {
			case tc.only:
				checkLocalGrant(t, m, localStatus, onlyGrant)
			case strings.HasPrefix(tc.line, "Defaults"):
				checkLocalGrant(t, m, localStatus, "custom sudo defaults")
			default:
				checkLocalGrant(t, m, localStatus, hostGrant)
			}
		})
	}
	m := sudoFiles()
	m.files[sudoersPath] = "#includedir /etc/sudoers.d/\n"
	checkLocalGrant(t, m, localStatus, onlyGrant)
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
	check := func(want string) {
		t.Helper()
		checkLocalGrant(t, src, localStatus, want)
	}
	check(onlyGrant)
	for _, mode := range []os.FileMode{0664, 0646} {
		require.NoError(t, os.Chmod(filepath.Join(root, sudoersPath), mode))
		check("incomplete sudoers files")
	}
	require.NoError(t, os.Chmod(filepath.Join(root, sudoersPath), 0644))
	ns := filepath.Join(root, "etc/nsswitch.conf")
	target := "/etc/authselect/nsswitch.conf"
	require.NoError(t, os.Mkdir(filepath.Join(root, "etc/authselect"), 0755))
	require.NoError(t, os.Rename(ns, filepath.Join(root, target)))
	require.NoError(t, os.Symlink(target, ns))
	check(onlyGrant)
	require.NoError(t, os.Chmod(filepath.Join(root, target), 0664))
	check(externalSource)
	require.NoError(t, os.Remove(ns))
	require.NoError(t, os.Symlink("/etc/group", ns))
	check(externalSource)
}

func TestLocalSudoTumbleweed(t *testing.T) {
	m := sudoFiles()
	m.files["/usr/lib/os-release"] = "ID=\"opensuse-tumbleweed\"\n"
	m.files["/usr/etc/nsswitch.conf"] = "passwd: compat systemd\ngroup: compat [SUCCESS=merge] systemd\n"
	delete(m.files, "/etc/nsswitch.conf")
	delete(m.files, sudoersPath)
	m.files["/usr/etc/sudoers"] = "Defaults!/usr/sbin/visudo env_keep += \"EDITOR VISUAL\"\nDefaults targetpw\nALL ALL=(ALL) ALL\n@includedir /usr/etc/sudoers.d\n@includedir /etc/sudoers.d\n"
	m.dirs["/usr/etc/sudoers.d"] = []string{}
	check := func(want string) {
		t.Helper()
		checkLocalGrant(t, m, localStatus, want)
	}
	check(onlyGrant)
	m.files[osReleasePath] = "ID=custom\nID_LIKE=opensuse-tumbleweed"
	check(onlyGrant)
	m.files[sudoersPath] = localPolicy + "alice ALL=(ALL) ALL\n"
	check(hostGrant)
	delete(m.files, sudoersPath)
	for _, path := range []string{sudoersPath, sudoConfPath, "/etc/nsswitch.conf"} {
		m.status[path] = statusUnreadable
		check(unreadableReason(path))
		delete(m.status, path)
	}
	m.files["/usr/etc/sudo.conf"] = "Plugin custom_policy custom.so"
	check("custom sudo configuration")
	m.files[sudoConfPath] = ""
	check(onlyGrant)
	delete(m.files, "/usr/etc/sudo.conf")
	m.dirs["/usr/etc/sudoers.d"] = []string{"host"}
	m.files["/usr/etc/sudoers.d/host"] = "alice ALL=(ALL) ALL"
	check(hostGrant)
}

func TestLocalSudoVendorConfig(t *testing.T) {
	m := sudoFiles()
	m.files[osReleasePath] = "ID=custom\nID_LIKE=opensuse-tumbleweed"
	m.files[vendorReleasePath] = "ID=opensuse-tumbleweed"
	m.files["/usr/etc/sudo.conf"] = "Plugin custom_policy custom.so"
	checkLocalGrant(t, m, localStatus, "custom sudo configuration")
	m.status[osReleasePath] = statusUnreadable
	checkLocalGrant(t, m, localStatus, "custom sudo configuration")
}

func TestLocalSudoSystemdBuiltins(t *testing.T) {
	m := sudoFiles()
	m.dirs["/run/systemd/userdb"] = []string{"io.systemd.DynamicUser", "io.systemd.NameServiceSwitch", "io.systemd.Multiplexer", "io.systemd.DropIn"}
	checkLocalGrant(t, m, localStatus, onlyGrant)
	m.dirs["/etc/userdb"] = []string{"alice:hostadmins.membership"}
	checkLocalGrant(t, m, localStatus, externalSource)
}

func TestLocalSudoVendorIncludeBase(t *testing.T) {
	m := sudoFiles()
	delete(m.files, sudoersPath)
	m.files["/usr/etc/sudoers"] = localPolicy + "@include local-policy\n"
	m.files["/etc/local-policy"] = "root ALL=(ALL) ALL\n"
	m.files["/usr/etc/local-policy"] = "alice ALL=(ALL) ALL\n"
	checkLocalGrant(t, m, localStatus, hostGrant)
}

func TestLocalSudoStockPolicy(t *testing.T) {
	for _, tc := range []struct {
		release string
		suse    bool
	}{
		{"ID=ubuntu", false},
		{"ID=rocky\nID_LIKE=\"rhel fedora\"", false},
		{"ID=opensuse-leap", true},
		{"ID=\"opensuse-tumbleweed\"", true},
		{"ID=sles", true},
		{"ID=custom\nID=sles", false},
		{"ID_LIKE=suse\nID_LIKE=suse", false},
		{"ID=custom\nID_LIKE='linux suse'", true},
		{"ID=custom\nID_LIKE=opensuse", true},
		{"ID=custom\nID_LIKE=nosuse", false},
		{"ID=custom\nID_LIKE=\"suse", false},
		{"", false},
	} {
		t.Run(tc.release, func(t *testing.T) {
			m := sudoFiles()
			m.files[sudoersPath] += "Defaults targetpw\nALL ALL=(ALL) ALL\n"
			if tc.release != "" {
				m.files["/etc/os-release"] = tc.release
			}
			want := "host grants sudo to all users"
			if tc.suse {
				want = onlyGrant
			}
			checkLocalGrant(t, m, localStatus, want)
			m.files["/usr/lib/os-release"] = "ID=sles\n"
			m.status["/etc/os-release"] = statusUnreadable
			checkLocalGrant(t, m, localStatus, "host grants sudo to all users")
		})
	}
}

func TestLocalSudoPolicyOptions(t *testing.T) {
	for i, tc := range []struct {
		groups, policy, reason string
	}{
		{"Alpacon", "", onlyGrant},
		{"Alpacon", "%users ALL=(ALL) ALL", hostGrant},
		{"Alpacon", "Defaults !case_insensitive_group", "custom sudo defaults"},
		{"Alpacon", "Defaults !case_insensitive_group,case_insensitive_group", "custom sudo defaults"},
		{"alpacon", "%users ALL=(ALL) ALL\nDefaults use_pty,!case_insensitive_group", hostGrant},
		{"alpacon", "%Users ALL=(ALL) ALL\nDefaults !case_insensitive_group", hostGrant},
		{"alpacon", "%users ALL=(ALL) ALL\nDefaults case_insensitive_group", hostGrant},
		{"alpacon", "Defaults use_pty,!case_insensitive_group", "custom sudo defaults"},
		{"alpacon", "Defaults case_insensitive_group", "custom sudo defaults"},
		{"alpacon", "Defaults:alice env_keep += \"case_insensitive_group\"", onlyGrant},
		{"alpacon", "Defaults:alice !case_insensitive_group", "custom sudo defaults"},
		{"alpacon", "Defaults case_insensitive_group=invalid", "custom sudo defaults"},
		{"alpacon", "Defaults:%USERS !targetpw", "custom sudo defaults"},
		{"alpacon", "Defaults targetpw", "custom sudo defaults"},
		{"alpacon", "Defaults:%USERS !targetpw\nDefaults !case_insensitive_group", "custom sudo defaults"},
		{"alpacon", "Defaults !case_insensitive_group\nDefaults:%USERS !targetpw", "custom sudo defaults"},
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			m := sudoFiles()
			m.files[osReleasePath] = "ID=opensuse-leap"
			m.files[sudoersPath] += "Defaults targetpw\nALL ALL=(ALL) ALL\n"
			m.files["/etc/group"] = tc.groups + ":x:42:alice\nUsers:x:100:\n"
			m.files[sudoersPath] += "@include /etc/local-policy\n"
			m.files["/etc/local-policy"] = tc.policy + "\n"
			checkLocalGrant(t, m, localStatus, tc.reason)
		})
	}
}

func TestLocalSudoReleaseFiles(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "usr/lib"), 0755))
	require.NoError(t, os.Mkdir(filepath.Join(root, "etc"), 0755))
	vendor := filepath.Join(root, vendorReleasePath)
	local := filepath.Join(root, osReleasePath)
	require.NoError(t, os.WriteFile(vendor, []byte("ID=opensuse-leap\n"), 0644))
	src := sudoSystemFiles{systemFiles{readerFor(t, root, nil)}}
	assert.True(t, suseHost(src))
	for _, target := range []string{"../usr/lib/os-release", vendorReleasePath} {
		require.NoError(t, os.Symlink(target, local))
		assert.True(t, suseHost(src))
		require.NoError(t, os.Remove(local))
	}
	require.NoError(t, os.WriteFile(local, []byte("ID=ubuntu\n"), 0644))
	assert.False(t, suseHost(src))
	require.NoError(t, os.Remove(local))
	require.NoError(t, os.Symlink("/other", local))
	assert.False(t, suseHost(src))
}
