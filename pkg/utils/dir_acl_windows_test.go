package utils

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func descriptor(t *testing.T, path string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	return sd
}

func addInstallationGrant(t *testing.T, path string) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	sddl := protectedFileSDDL
	if info.IsDir() {
		sddl = protectedDirSDDL
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	sd, err := windows.SecurityDescriptorFromString(sddl + "(A;;FR;;;" + user.User.Sid.String() + ")")
	require.NoError(t, err)
	acl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil))
	before, _, err := descriptor(t, path).DACL()
	require.NoError(t, err)
	require.EqualValues(t, 3, before.AceCount)
}

func TestWindowsInstallationPermissions(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires an elevated installer")
	}
	t.Run("CreateAndReopen", func(t *testing.T) {
		t.Setenv("ProgramData", t.TempDir())
		require.NoError(t, EnsureDirectories())
		require.True(t, ConfigDirSecured())
		for _, dir := range []string{ConfigDir(), DataDir(), RunDir(), LogDir()} {
			sd := descriptor(t, dir)
			assert.True(t, protectedConfigACL(sd, true, installationRoot), "%s: %s", dir, sd.String())
			owner, _, err := sd.Owner()
			require.NoError(t, err)
			assert.True(t, owner.IsWellKnown(windows.WinBuiltinAdministratorsSid))
		}
		conf := filepath.Join(ConfigDir(), "alpamon.conf")
		for _, body := range []string{"first", "second", "first"} {
			managed, err := WriteManagedConfig(conf, []byte(body))
			require.NoError(t, err)
			require.True(t, managed)
			got, err := os.ReadFile(conf)
			require.NoError(t, err)
			assert.Equal(t, body, string(got))
			assert.True(t, protectedConfigACL(descriptor(t, conf), false, configuration))
		}
		before := descriptor(t, ConfigDir()).String()
		require.NoError(t, SecureConfigDir())
		assert.Equal(t, before, descriptor(t, ConfigDir()).String())
		release, err := PinConfigFiles(false, conf)
		require.NoError(t, err)
		defer release()
		assert.Error(t, os.Rename(ConfigDir(), ConfigDir()+".other"))
	})
	for _, child := range []string{"", "data", "run", "log"} {
		t.Run("Existing/"+child, func(t *testing.T) {
			t.Setenv("ProgramData", t.TempDir())
			if child != "" {
				root, err := openConfigRoot(true)
				require.NoError(t, err)
				require.NoError(t, root.Close())
			}
			dir := filepath.Join(ConfigDir(), child)
			require.NoError(t, os.Mkdir(dir, 0700))
			addInstallationGrant(t, dir)
			require.NoError(t, EnsureDirectories())
			assert.True(t, protectedConfigACL(descriptor(t, dir), true, managedChild))
		})
	}
	t.Run("Owner", func(t *testing.T) {
		t.Setenv("ProgramData", t.TempDir())
		require.NoError(t, os.Mkdir(ConfigDir(), 0700))
		users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
		require.NoError(t, err)
		enablePrivilege(t, "SeRestorePrivilege")
		require.NoError(t, windows.SetNamedSecurityInfo(ConfigDir(), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, users, nil, nil, nil))
		before := descriptor(t, ConfigDir()).String()
		require.ErrorContains(t, EnsureDirectories(), folderMessage)
		assert.Equal(t, before, descriptor(t, ConfigDir()).String())
		assert.False(t, ConfigDirSecured())
	})
	t.Run("Contents", func(t *testing.T) {
		t.Setenv("ProgramData", t.TempDir())
		require.NoError(t, EnsureDirectories())
		archive := filepath.Join(LogDir(), "archive")
		require.NoError(t, os.Mkdir(archive, 0700))
		for _, path := range []string{
			filepath.Join(DataDir(), "state"),
			filepath.Join(RunDir(), "agent.pid"),
			filepath.Join(ConfigDir(), "alpamon.conf"),
			filepath.Join(ConfigDir(), "alpamon.conf.bak.1"),
			filepath.Join(ConfigDir(), "settings"),
			filepath.Join(LogDir(), "alpamon.log"),
			filepath.Join(archive, "previous.log"),
		} {
			require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
			addInstallationGrant(t, path)
			release, err := PinInstallation()
			require.NoError(t, err)
			release()
			assert.True(t, protectedConfigACL(descriptor(t, path), false, managedChild), path)
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "original", string(got))
		}
	})
	for _, location := range []string{"top", "log", "archive"} {
		t.Run("Optional/"+location, func(t *testing.T) {
			t.Setenv("ProgramData", t.TempDir())
			require.NoError(t, EnsureDirectories())
			dir := ConfigDir()
			if location != "top" {
				dir = LogDir()
			}
			unavailable := filepath.Join(dir, "optional.txt")
			if location == "archive" {
				require.NoError(t, os.Mkdir(unavailable, 0700))
			} else {
				require.NoError(t, os.WriteFile(unavailable, nil, 0600))
			}
			users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
			require.NoError(t, err)
			enablePrivilege(t, "SeRestorePrivilege")
			require.NoError(t, windows.SetNamedSecurityInfo(unavailable, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, users, nil, nil, nil))
			before := descriptor(t, unavailable).String()
			later := filepath.Join(dir, "second.txt")
			require.NoError(t, os.WriteFile(later, nil, 0600))
			addInstallationGrant(t, later)

			var logs bytes.Buffer
			previous := log.Logger
			log.Logger = zerolog.New(&logs)
			t.Cleanup(func() { log.Logger = previous })
			release, err := PinInstallation()
			require.NoError(t, err)
			release()
			assert.Regexp(t, `"level":"warn".*"error":".*optional\.txt`, logs.String())
			assert.Equal(t, before, descriptor(t, unavailable).String())
			assert.True(t, protectedConfigACL(descriptor(t, later), false, managedChild))
		})
	}
	t.Run("Runtime", func(t *testing.T) {
		t.Setenv("ProgramData", t.TempDir())
		require.NoError(t, EnsureDirectories())
		for _, dir := range []string{RunDir(), DataDir()} {
			t.Chdir(dir)
			listener, err := net.Listen("unix", "local")
			require.NoError(t, err)
			err = SecureConfigDir()
			require.NoError(t, listener.Close())
			if dir == RunDir() {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, filepath.Join(dir, "local"))
			}
		}
	})
	t.Run("AdditionalConfiguration", func(t *testing.T) {
		t.Setenv("ProgramData", t.TempDir())
		require.NoError(t, EnsureDirectories())
		file := filepath.Join(ConfigDir(), "extra.CONF")
		require.NoError(t, os.WriteFile(file, []byte("settings"), 0600))
		addInstallationGrant(t, file)
		// On Windows os.Stat can defer the file ID lookup until after replacement.
		root, err := os.OpenRoot(ConfigDir())
		require.NoError(t, err)
		defer releasePin(root)
		before, err := root.Lstat(filepath.Base(file))
		require.NoError(t, err)
		require.NoError(t, os.Mkdir(filepath.Join(ConfigDir(), "unused.conf"), 0700))
		release, err := PinInstallation()
		require.NoError(t, err)
		release()
		after, err := root.Lstat(filepath.Base(file))
		require.NoError(t, err)
		assert.False(t, os.SameFile(before, after))
		assert.True(t, protectedConfigACL(descriptor(t, file), false, configuration))
		got, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.Equal(t, "settings", string(got))
	})
	t.Run("RemovedEntry", func(t *testing.T) {
		t.Setenv("ProgramData", t.TempDir())
		require.NoError(t, EnsureDirectories())
		root, err := os.OpenRoot(RunDir())
		require.NoError(t, err)
		defer releasePin(root)
		require.NoError(t, root.WriteFile("trial.pid", nil, 0600))
		before, err := root.Lstat("trial.pid")
		require.NoError(t, err)
		require.NoError(t, root.Remove("trial.pid"))
		f, err := checkEntry(root, "trial.pid", before, runEntry)
		assert.ErrorIs(t, err, errEntryGone)
		assert.Nil(t, f)
	})
	t.Run("DirectoryLink", func(t *testing.T) {
		t.Setenv("ProgramData", t.TempDir())
		target := t.TempDir()
		before := descriptor(t, target).String()
		require.NoError(t, os.Symlink(target, ConfigDir()))
		require.ErrorContains(t, EnsureDirectories(), folderMessage)
		entries, err := os.ReadDir(target)
		require.NoError(t, err)
		assert.Empty(t, entries)
		assert.Equal(t, before, descriptor(t, target).String())
	})
}

func TestWindowsInstallationDescriptor(t *testing.T) {
	inherited, err := windows.SecurityDescriptorFromString("O:BAD:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)")
	require.NoError(t, err)
	assert.False(t, protectedConfigACL(inherited, true, installationRoot))
	assert.True(t, protectedConfigACL(inherited, true, managedChild))
	file, err := windows.SecurityDescriptorFromString("O:SYD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)")
	require.NoError(t, err)
	assert.True(t, protectedConfigACL(file, false, runEntry))
	extra, err := windows.SecurityDescriptorFromString("O:SYD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FR;;;BU)")
	require.NoError(t, err)
	assert.False(t, protectedConfigACL(extra, false, runEntry))
	for _, test := range []struct {
		sddl string
		want bool
	}{
		{protectedDirSDDL, true},
		{"O:SYD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", true},
		{"O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false},
		{"O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false},
		{"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FR;;;BU)", false},
		{"O:BAD:P(A;OICI;FA;;;SY)(A;;FA;;;BA)", false},
		{"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;SY)", false},
		{"O:BAD:P(A;OICI;FR;;;SY)(A;OICI;FA;;;BA)", false},
	} {
		sd, err := windows.SecurityDescriptorFromString(test.sddl)
		require.NoError(t, err)
		assert.Equal(t, test.want, protectedConfigACL(sd, true, installationRoot), test.sddl)
	}
}

func enablePrivilege(t *testing.T, name string) {
	t.Helper()
	var token windows.Token
	require.NoError(t, windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token))
	defer func() { _ = token.Close() }()
	var luid windows.LUID
	require.NoError(t, windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid))
	privs := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges:     [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}},
	}
	require.NoError(t, windows.AdjustTokenPrivileges(token, false, &privs, 0, nil, nil), "enable %s", name)
}
