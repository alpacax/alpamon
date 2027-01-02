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
			before := descriptor(t, dir).String()
			err := EnsureDirectories()
			require.ErrorContains(t, err, folderMessage)
			assert.ErrorContains(t, err, dir)
			assert.False(t, ConfigDirSecured())
			assert.Equal(t, before, descriptor(t, dir).String())
			_, err = os.Stat(filepath.Join(ConfigDir(), "alpamon.conf"))
			assert.ErrorIs(t, err, os.ErrNotExist)
		})
	}
	t.Run("OtherFiles", func(t *testing.T) {
		t.Setenv("ProgramData", t.TempDir())
		require.NoError(t, EnsureDirectories())
		target := filepath.Join(t.TempDir(), "other")
		require.NoError(t, os.WriteFile(target, []byte("original"), 0600))
		before := descriptor(t, target).String()
		require.NoError(t, os.Link(target, filepath.Join(DataDir(), "other")))
		require.NoError(t, EnsureDirectories())
		assert.Equal(t, before, descriptor(t, target).String())
		conf := filepath.Join(ConfigDir(), "alpamon.conf")
		require.NoError(t, os.Link(target, conf))
		require.ErrorContains(t, SecureConfigDir(), folderMessage)
		assert.False(t, ConfigDirSecured())
		assert.Equal(t, before, descriptor(t, target).String())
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
