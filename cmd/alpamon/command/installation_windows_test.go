package command

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/svcdef"
	"github.com/alpacax/alpamon/v2/pkg/updater"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWindowsInstallationRestart(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires an elevated installer")
	}
	for _, layout := range []string{"data", "working", "pending"} {
		t.Run(layout, func(t *testing.T) {
			t.Setenv("ProgramData", t.TempDir())
			t.Chdir(t.TempDir())
			if layout == "data" {
				require.NoError(t, utils.EnsureDirectories())
			} else {
				require.NoError(t, utils.SecureConfigDir())
			}
			ctx := t.Context()
			conf := config.Files(name)[0]
			managed, err := utils.WriteManagedConfig(conf, []byte("test"))
			require.NoError(t, err)
			require.True(t, managed)
			path, err := db.Path()
			require.NoError(t, err)
			store, err := identity.Open(ctx)
			require.NoError(t, err)
			key, err := store.InstallationKey(ctx)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			root, err := os.OpenRoot(filepath.Dir(path))
			require.NoError(t, err)
			defer func() { assert.NoError(t, root.Close()) }()
			before, err := root.Lstat(filepath.Base(path))
			require.NoError(t, err)
			idPath := filepath.Join(filepath.Dir(path), "identity")
			sd, err := windows.GetNamedSecurityInfo(idPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
			require.NoError(t, err)
			require.True(t, utils.OwnerOnlyFileACL(sd))
			if layout == "pending" {
				require.NoError(t, utils.EnsureDirectories())
				require.NoError(t, os.WriteFile(updater.MarkerPath(), []byte("fixture"), 0600))
			}
			for _, stage := range []string{"upgrade", "restart"} {
				require.NoError(t, utils.SecureConfigDir(), stage)
				reopened, err := openConfiguredStore(ctx, conf)
				require.NoError(t, err)
				current, err := reopened.InstallationKey(ctx)
				require.NoError(t, err)
				require.NoError(t, reopened.Close())
				assert.Equal(t, key.PublicKey, current.PublicKey, stage)
				if layout == "pending" {
					if stage == "upgrade" {
						require.NoError(t, updater.ClearPending())
					}
					_, err := os.Lstat(filepath.Join(utils.DataDir(), filepath.Base(path)))
					assert.ErrorIs(t, err, os.ErrNotExist)
				} else {
					got, err := db.Path()
					require.NoError(t, err)
					assert.Equal(t, path, got)
				}
				after, err := root.Lstat(filepath.Base(path))
				require.NoError(t, err)
				assert.True(t, os.SameFile(before, after))
				assert.Equal(t, layout != "working", utils.ConfigDirSecured())
			}
			afterSD, err := windows.GetNamedSecurityInfo(idPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
			require.NoError(t, err)
			assert.Equal(t, sd.String(), afterSD.String())

			entries, err := os.ReadDir(idPath)
			require.NoError(t, err)
			require.Len(t, entries, 1)
			material := filepath.Join(idPath, entries[0].Name())
			require.NoError(t, os.Remove(material))
			stopped, err := openConfiguredStore(ctx, conf)
			require.ErrorContains(t, err, "corrupt protected identity store")
			assert.Nil(t, stopped)
			entries, err = os.ReadDir(idPath)
			require.NoError(t, err)
			assert.Empty(t, entries)
		})
	}
	t.Run("MissingStore", func(t *testing.T) {
		t.Setenv("ProgramData", t.TempDir())
		t.Chdir(t.TempDir())
		require.NoError(t, utils.SecureConfigDir())
		_, err := openConfiguredStore(t.Context(), config.Files(name)[0])
		require.ErrorContains(t, err, utils.DataDir())
		assert.ErrorContains(t, err, "register --force")
		assert.NotContains(t, err.Error(), "set it aside")
		_, err = os.Stat(utils.DataDir())
		assert.ErrorIs(t, err, os.ErrNotExist)
	})
}

func TestWindowsInstallationStartup(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("ProgramData", t.TempDir())
	files := config.Files(name)
	require.NoError(t, os.WriteFile(files[1], []byte(testConf(testURL, "development")), 0600))
	for _, scenario := range []string{"Absent", "Empty", "Installed"} {
		t.Run(scenario, func(t *testing.T) {
			t.Setenv("ProgramData", t.TempDir())
			files := config.Files(name)
			want := files[1]
			if scenario != "Absent" {
				require.NoError(t, utils.SecureConfigDir())
				var content []byte
				if scenario == "Installed" {
					content = []byte(testConf(testURL, "installed"))
					want = files[0]
				}
				managed, err := utils.WriteManagedConfig(files[0], content)
				require.NoError(t, err)
				require.True(t, managed)
			}
			release, err := utils.PinInstallation()
			require.NoError(t, err)
			defer release()
			assert.Equal(t, want, config.LoadConfig(files, wsPath, controlWsPath).ConfigPath)
		})
	}
	t.Run("Unverified", func(t *testing.T) {
		t.Setenv("ProgramData", t.TempDir())
		require.NoError(t, os.WriteFile(utils.ConfigDir(), nil, 0600))
		release, err := utils.PinInstallation()
		require.ErrorContains(t, err, utils.ConfigDir())
		assert.ErrorContains(t, err, "set it aside")
		assert.ErrorContains(t, err, "alpamon register")
		assert.ErrorContains(t, err, "workspace URL and token")
		assert.Nil(t, release)
		assert.False(t, utils.ConfigDirSecured())
	})
}

func TestWindowsInstallationRecoveryWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		assert.False(t, waitForRecovery(t.Context()))
		assert.Greater(t, time.Since(start), svcdef.RecoveryResetSeconds*time.Second)
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		time.AfterFunc(time.Second, stop)
		start = time.Now()
		assert.True(t, waitForRecovery(ctx))
		assert.Equal(t, time.Second, time.Since(start))
	})
}
