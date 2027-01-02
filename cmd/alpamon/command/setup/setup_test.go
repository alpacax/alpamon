package setup

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func useConfigPaths(t *testing.T, template string) {
	t.Helper()
	target, source := configTarget, templateFilePath
	t.Cleanup(func() { configTarget, templateFilePath = target, source })
	root := t.TempDir()
	t.Setenv("ProgramData", root)
	dir := filepath.Join(root, "alpamon")
	if runtime.GOOS == "windows" {
		require.NoError(t, utils.SecureConfigDir())
	} else {
		require.NoError(t, os.Mkdir(dir, 0o700))
	}
	configTarget, templateFilePath = filepath.Join(dir, "alpamon.conf"), filepath.Join(dir, "alpamon.config.tmpl")
	require.NoError(t, os.WriteFile(templateFilePath, []byte(template), 0o600))
	t.Setenv("ALPACON_URL", "https://alpacon.example.com")
	t.Setenv("PLUGIN_ID", "id-1")
	t.Setenv("PLUGIN_KEY", "key-1")
}

func TestWriteConfig_WhenWritten_ThenOnlyTheOwnerCanReadTheKey(t *testing.T) {
	useConfigPaths(t, "id = {{.ID}}\nkey = {{.Key}}\n")

	require.NoError(t, writeConfig())

	content, err := os.ReadFile(configTarget)
	require.NoError(t, err)
	assert.Equal(t, "id = id-1\nkey = key-1\n", string(content))
	if runtime.GOOS != "windows" { // there the directory ACL protects it
		info, err := os.Stat(configTarget)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

func TestWriteConfig_GivenTemplateThatFails_WhenWritten_ThenTheOldConfigStays(t *testing.T) {
	useConfigPaths(t, "key = {{.Key}}\n{{.Missing}}")
	require.NoError(t, os.WriteFile(configTarget, []byte("old"), 0o600))

	require.ErrorContains(t, writeConfig(), "failed to execute template")

	content, err := os.ReadFile(configTarget)
	require.NoError(t, err)
	assert.Equal(t, "old", string(content))
}

func TestWriteConfig_GivenConfigOthersCanRead_WhenWritten_ThenOnlyTheOwnerCanReadIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits for others")
	}
	useConfigPaths(t, "key = {{.Key}}\n")
	require.NoError(t, os.WriteFile(configTarget, nil, 0o600))
	require.NoError(t, os.Chmod(configTarget, 0o644))

	require.NoError(t, writeConfig())

	info, err := os.Stat(configTarget)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestWriteConfig_GivenSymlink_WhenWritten_ThenTheLinkIsReplacedAndItsTargetStays(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SecureConfigDir refuses a link in the directory")
	}
	useConfigPaths(t, "key = {{.Key}}\n")
	linked := filepath.Join(t.TempDir(), "linked.conf")
	require.NoError(t, os.WriteFile(linked, []byte("old"), 0o644))
	require.NoError(t, os.Symlink(linked, configTarget))

	require.NoError(t, writeConfig())

	info, err := os.Lstat(configTarget)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	content, err := os.ReadFile(linked)
	require.NoError(t, err)
	assert.Equal(t, "old", string(content), "the key must not reach a file outside the config directory")
}

func TestWindowsInstallationKeepConfig(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows setup")
	}
	input, err := os.Open(os.DevNull)
	require.NoError(t, err)
	previous := os.Stdin
	os.Stdin = input
	t.Cleanup(func() { os.Stdin = previous; assert.NoError(t, input.Close()) })
	useConfigPaths(t, "unused")
	require.NoError(t, os.WriteFile(configTarget, []byte("existing"), 0600))
	require.NoError(t, os.Remove(templateFilePath))
	require.NoError(t, os.Mkdir(templateFilePath, 0700))
	require.NoError(t, SetupCmd.RunE(SetupCmd, nil))
	data, err := os.ReadFile(configTarget)
	require.NoError(t, err)
	assert.Equal(t, "existing", string(data))
}
