package register

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWindowsInstallationRegistration(t *testing.T) {
	working := t.TempDir()
	previous := serviceDirectory
	serviceDirectory = func() (string, error) { return working, nil }
	t.Cleanup(func() { serviceDirectory = previous })
	cfg := withRecoveryTestEnv(t, mockRegisterServer("new-id", nil))
	detectPlatformFn = func() (string, error) { return "windows", nil }
	ensureDirectoriesFn = ensureDirectories
	rights := func(t *testing.T, path string) string {
		t.Helper()
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		require.NoError(t, err)
		return sd.String()
	}
	check := func(stage string) {
		t.Helper()
		release, err := utils.PinConfigFiles(false, cfg)
		require.NoError(t, err, stage)
		defer release()
		require.FileExists(t, cfg, stage)
		assert.True(t, utils.ConfigDirSecured(), stage)
		for _, path := range []string{utils.ConfigDir(), cfg} {
			acl := rights(t, path)
			assert.Contains(t, acl, ";;;BA)", stage)
			assert.Contains(t, acl, ";;;SY)", stage)
			assert.Equal(t, 2, strings.Count(acl, "("), stage)
		}
	}
	require.NoError(t, runRegister(testCmd(), nil))
	check("install")
	require.NoError(t, runUnregister(testCmd(), nil))
	require.NoError(t, runRegister(testCmd(), nil))
	check("reinstall")
	force = true
	require.NoError(t, runRegister(testCmd(), nil))
	check("force")
	require.NoError(t, utils.SecureConfigDir())
	check("upgrade")
	release, err := utils.PinInstallation()
	require.NoError(t, err)
	defer release()
	check("restart")
}

func TestWindowsInstallationExistingDirectory(t *testing.T) {
	withRecoveryTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Fail(t, "Registration reached the server before checking the folder")
	})
	t.Setenv("ProgramData", t.TempDir())
	configPath = filepath.Join(utils.ConfigDir(), "alpamon.conf")
	require.NoError(t, os.WriteFile(utils.ConfigDir(), nil, 0600))
	for _, replace := range []bool{false, true} {
		force = replace
		err := runRegister(testCmd(), nil)
		require.ErrorContains(t, err, utils.ConfigDir())
		assert.ErrorContains(t, err, "Alpamon cannot verify this folder's permissions.")
		_, err = os.Lstat(configPath)
		assert.ErrorIs(t, err, os.ErrNotExist)
	}
}

func TestWindowsInstallationForceWithoutData(t *testing.T) {
	for _, state := range []string{"Absent", "Existing", "Empty", "Directory", "Identity"} {
		t.Run(state, func(t *testing.T) {
			var deleted []string
			cfg := withRecoveryTestEnv(t, mockRegisterServer("new-id", &deleted))
			detectPlatformFn = func() (string, error) { return "windows", nil }
			require.NoError(t, writeConfigFile(&RegisterResponse{ID: "old-id", Key: "fixture"}))
			store := filepath.Join(t.TempDir(), "alpamon.db")
			ensureDirectoriesFn = ensureDirectories
			previous := serviceDirectory
			serviceDirectory = func() (string, error) { return filepath.Dir(store), nil }
			t.Cleanup(func() { serviceDirectory = previous })
			switch state {
			case "Existing":
				require.NoError(t, os.WriteFile(store, []byte("fixture"), 0600))
			case "Empty":
				require.NoError(t, os.WriteFile(store, nil, 0600))
			case "Directory":
				require.NoError(t, os.Mkdir(store, 0700))
			case "Identity":
				dir := filepath.Join(filepath.Dir(store), "identity")
				require.NoError(t, os.Mkdir(dir, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "fixture.material"), []byte("fixture"), 0600))
			}
			force = true
			err := runRegister(testCmd(), nil)
			if state == "Empty" || state == "Directory" || state == "Identity" {
				require.ErrorContains(t, err, store)
				assert.Equal(t, []string{"new-id"}, deleted)
				data, readErr := os.ReadFile(cfg)
				require.NoError(t, readErr)
				assert.Contains(t, string(data), "old-id")
			} else {
				require.NoError(t, err)
				assert.Equal(t, []string{"old-id"}, deleted)
			}
			if state == "Absent" {
				assert.DirExists(t, utils.DataDir())
				assert.True(t, utils.ConfigDirSecured())
			} else {
				_, err = os.Lstat(utils.DataDir())
				assert.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
}

func TestWindowsInstallationRegistrationStore(t *testing.T) {
	for _, state := range []string{"Identity", "IdentityFile", "EmptyDatabase", "EmptyWithIdentity", "NoConfig", "EmptyConfig"} {
		t.Run(state, func(t *testing.T) {
			var deleted []string
			cfg := withRecoveryTestEnv(t, mockRegisterServer("new-id", &deleted))
			detectPlatformFn = func() (string, error) { return "windows", nil }
			ensureDirectoriesFn = ensureDirectories
			working := t.TempDir()
			previous := serviceDirectory
			serviceDirectory = func() (string, error) { return working, nil }
			t.Cleanup(func() { serviceDirectory = previous })

			dir := working
			var original []byte
			switch state {
			case "Identity", "IdentityFile", "EmptyDatabase", "EmptyWithIdentity":
				require.NoError(t, utils.EnsureDirectories())
				dir = utils.DataDir()
				require.NoError(t, writeConfigFile(&RegisterResponse{ID: "old-id", Key: "fixture"}))
				var err error
				original, err = os.ReadFile(cfg)
				require.NoError(t, err)
			case "EmptyConfig":
				require.NoError(t, os.WriteFile(cfg, nil, 0600))
			}
			store := filepath.Join(dir, "alpamon.db")
			if state == "Identity" || state == "EmptyWithIdentity" {
				identity := filepath.Join(dir, "identity")
				require.NoError(t, os.Mkdir(identity, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(identity, "fixture.material"), []byte("fixture"), 0600))
			}
			if state == "IdentityFile" {
				client, err := db.Open(t.Context(), store)
				require.NoError(t, err)
				require.NoError(t, client.Close())
				require.NoError(t, os.WriteFile(filepath.Join(dir, "identity"), nil, 0600))
			} else if state != "Identity" {
				require.NoError(t, os.WriteFile(store, nil, 0600))
			}

			force = true
			err := runRegister(testCmd(), nil)
			if state == "EmptyDatabase" {
				require.NoError(t, err)
				assert.Equal(t, []string{"old-id"}, deleted)
				return
			}
			assert.ErrorContains(t, err, store)
			assert.Equal(t, []string{"new-id"}, deleted)
			got, err := os.ReadFile(cfg)
			if original == nil {
				assert.ErrorIs(t, err, os.ErrNotExist)
				_, err = os.Lstat(utils.DataDir())
				assert.ErrorIs(t, err, os.ErrNotExist)
			} else {
				require.NoError(t, err)
				assert.Equal(t, original, got)
			}
		})
	}
}
