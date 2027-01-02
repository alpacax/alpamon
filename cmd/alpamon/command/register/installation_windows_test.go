package register

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWindowsInstallationRegistration(t *testing.T) {
	cfg := withRecoveryTestEnv(t, mockRegisterServer("new-id", nil))
	detectPlatformFn = func() (string, error) { return "windows", nil }
	ensureDirectoriesFn = prepareInstallation
	outside := filepath.Join(t.TempDir(), "other")
	require.NoError(t, os.WriteFile(outside, []byte("unchanged"), 0600))
	require.NoError(t, os.Link(outside, filepath.Join(utils.ConfigDir(), "other")))
	rights := func(t *testing.T, path string) string {
		t.Helper()
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		require.NoError(t, err)
		return sd.String()
	}
	before := rights(t, outside)
	for _, stage := range []string{"Install", "Reinstall", "Force", "Upgrade", "Restart"} {
		t.Run(stage, func(t *testing.T) {
			switch stage {
			case "Install":
				require.NoError(t, runRegister(testCmd(), nil))
			case "Reinstall":
				require.NoError(t, runUnregister(testCmd(), nil))
				require.NoError(t, runRegister(testCmd(), nil))
			case "Force":
				force = true
				require.NoError(t, runRegister(testCmd(), nil))
			case "Upgrade", "Restart":
				require.NoError(t, utils.SecureConfigDir())
			}
			release, err := utils.PinConfigFiles(false, cfg)
			require.NoError(t, err)
			defer release()
			require.FileExists(t, cfg)
			assert.True(t, utils.ConfigDirSecured())
			for _, path := range []string{utils.ConfigDir(), cfg} {
				acl := rights(t, path)
				assert.Contains(t, acl, ";;;BA)")
				assert.Contains(t, acl, ";;;SY)")
				assert.Equal(t, 2, strings.Count(acl, "("))
			}
			assert.Equal(t, before, rights(t, outside))
		})
	}
}

func TestWindowsInstallationExistingDirectory(t *testing.T) {
	withRecoveryTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Fail(t, "Registration reached the server before checking the folder")
	})
	t.Setenv("ProgramData", t.TempDir())
	configPath = filepath.Join(utils.ConfigDir(), "alpamon.conf")
	require.NoError(t, os.Mkdir(utils.ConfigDir(), 0700))
	for _, replace := range []bool{false, true} {
		force = replace
		err := runRegister(testCmd(), nil)
		require.ErrorContains(t, err, utils.ConfigDir())
		assert.ErrorContains(t, err, "Alpamon cannot verify this folder's permissions. Have an administrator set it aside, then retry with a clean folder.")
		_, err = os.Lstat(configPath)
		assert.ErrorIs(t, err, os.ErrNotExist)
	}
}

func TestWindowsInstallationForceWithoutData(t *testing.T) {
	cfg := withRecoveryTestEnv(t, mockRegisterServer("new-id", nil))
	ensureDirectoriesFn = prepareInstallation
	detectPlatformFn = func() (string, error) { return "windows", nil }
	require.NoError(t, writeConfigFile(&RegisterResponse{ID: "old-id", Key: "fixture"}))
	force = true
	require.NoError(t, runRegister(testCmd(), nil))
	require.FileExists(t, cfg)
	_, err := os.Lstat(utils.DataDir())
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.False(t, utils.ConfigDirSecured())
}
