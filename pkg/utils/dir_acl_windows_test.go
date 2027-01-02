package utils

import (
	"os"
	"path/filepath"
	"testing"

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
			assert.True(t, protectedConfigACL(sd, true), "%s: %s", dir, sd.String())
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
			assert.True(t, protectedConfigACL(descriptor(t, conf), false))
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
			require.NoError(t, EnsureDirectories())
			assert.True(t, protectedConfigACL(descriptor(t, dir), true))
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
		for _, dir := range []string{DataDir(), RunDir(), ConfigDir()} {
			path := filepath.Join(dir, "alpamon.conf")
			require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
			require.NoError(t, SecureConfigDir())
			assert.True(t, protectedConfigACL(descriptor(t, path), false))
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "original", string(got))
		}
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
		assert.Equal(t, test.want, protectedConfigACL(sd, true), test.sddl)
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
