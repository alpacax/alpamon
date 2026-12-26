package utils

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	modulePath = "/usr/libexec/sudo/alpacon_approval.so"
	pluginLine = "Plugin approval_plugin " + modulePath
)

func TestSudoBanners(t *testing.T) {
	for _, tt := range []struct {
		banner, kind, version, plugin, reason string
	}{
		{"Sudo version 1.9.15p5\nmore details", "sudo", "1.9.15", "active", ""},
		{"Sudo version 1.9", "sudo", "1.9", "active", ""},
		{"Sudo version 1.10.1", "sudo", "1.10.1", "active", ""},
		{"Sudo version 2.0", "sudo", "2.0", "active", ""},
		{"Sudo version 1.8.31p2", "sudo", "1.8.31", "inactive", "not_supported"},
		{"sudo-rs 0.2.13-0ubuntu1.2", "sudo-rs", "0.2.13", "inactive", "not_supported"},
		{"SUDO-RS 1.0", "sudo-rs", "1.0", "inactive", "not_supported"},
		{"", "unknown", "", "unknown", ""},
		{"Sudo Versión 1.9.10", "unknown", "", "unknown", ""},
		{"warning\nSudo version 1.9", "unknown", "", "unknown", ""},
		{"Sudo version 1.9.", "unknown", "", "unknown", ""},
		{"Sudo version 1.9junk", "unknown", "", "unknown", ""},
		{"Sudo version 1.9.1.2", "unknown", "", "unknown", ""},
		{"sudo-rs unknown", "unknown", "", "unknown", ""},
		{"Sudo version 1.9-" + strings.Repeat("a", 300), "unknown", "", "unknown", ""},
	} {
		t.Run(tt.banner, func(t *testing.T) {
			c := sudoFixture(t)
			sudoFile(t, c, "/usr/bin/sudo", "#!/bin/sh\nprintf '%s\\n' '"+tt.banner+"'\n", 0755)
			got := c.get()
			assert.Equal(t, &SudoReport{Schema: 1, Kind: tt.kind, Version: tt.version, Plugin: tt.plugin, Reason: tt.reason}, got)
			data, err := json.Marshal(got)
			require.NoError(t, err)
			assert.LessOrEqual(t, len(data), 128)
		})
	}
}

func TestSudoPluginLines(t *testing.T) {
	for _, tt := range []struct {
		name, config, plugin, reason string
	}{
		{"new layout", "\tPlUgIn\tapproval_plugin  " + modulePath + " option # comment", "active", ""},
		{"old layout", "Plugin approval_plugin /usr/lib/sudo/alpacon_approval.so", "active", ""},
		{"comment", "  #  " + pluginLine, "inactive", "commented_out"},
		{"both", "# " + pluginLine + "\n" + pluginLine, "active", ""},
		{"other", "Plugin sudoers_policy sudoers.so", "inactive", "not_configured"},
		{"mention", "# alpacon_approval.so\nSet foo " + modulePath, "inactive", "not_configured"},
		{"argument", "Plugin other other.so " + modulePath, "inactive", "not_configured"},
		{"suffix", pluginLine + ".bak", "inactive", "not_configured"},
		{"inline comment", "Plugin other other.so # " + pluginLine, "inactive", "not_configured"},
		{"wrong path", "Plugin approval_plugin /opt/alpacon_approval.so", "inactive", "file_missing"},
		{"relative", "Plugin approval_plugin alpacon_approval.so", "unknown", ""},
		{"symbol", "Plugin other " + modulePath, "unknown", ""},
		{"duplicate", pluginLine + "\n" + pluginLine, "unknown", ""},
		{"nul", pluginLine + "\x00", "unknown", ""},
		{"continuation", "Set foo \\\n" + pluginLine, "unknown", ""},
		{"non-ASCII separator", "Plugin\xc2\xa0approval_plugin " + modulePath, "unknown", ""},
		{"over limit", pluginLine + "\n#" + strings.Repeat(" ", 65536), "unknown", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := sudoFixture(t)
			sudoFile(t, c, "/usr/lib/sudo/alpacon_approval.so", "old", 0644)
			sudoFile(t, c, "/etc/sudo.conf", tt.config, 0644)
			got := c.get()
			assert.Equal(t, &SudoReport{Schema: 1, Kind: "sudo", Version: "1.9.15", Plugin: tt.plugin, Reason: tt.reason}, got)
		})
	}
}

func TestSudoPluginFiles(t *testing.T) {
	c := sudoFixture(t)
	module := filepath.Join(c.root, modulePath)
	conf := filepath.Join(c.root, "/etc/sudo.conf")
	require.Equal(t, "active", c.get().Plugin)
	for _, mode := range []os.FileMode{0664, 0646} {
		require.NoError(t, os.Chmod(module, mode))
		assert.Equal(t, "unknown", c.get().Plugin)
	}
	require.NoError(t, os.Remove(module))
	assert.Equal(t, "file_missing", c.get().Reason)
	require.NoError(t, os.Mkdir(module, 0755))
	assert.Equal(t, "unknown", c.get().Plugin)
	require.NoError(t, os.Remove(module))
	sudoFile(t, c, modulePath, "", 0644)
	assert.Equal(t, "unknown", c.get().Plugin)
	sudoFile(t, c, modulePath, "module", 0644)
	require.NoError(t, os.Chmod(conf, 0666))
	assert.Equal(t, "unknown", c.get().Plugin)
	require.NoError(t, os.Remove(conf))
	assert.Equal(t, "not_configured", c.get().Reason)
}

func TestSudoPluginLinks(t *testing.T) {
	for _, name := range []string{"/etc/sudo.conf", modulePath} {
		t.Run(name, func(t *testing.T) {
			c := sudoFixture(t)
			original := filepath.Join(c.root, name)
			dir := filepath.Join(c.root, "opt", "links")
			require.NoError(t, os.MkdirAll(dir, 0755))
			target := filepath.Join(c.root, "opt", "target")
			require.NoError(t, os.Rename(original, target))
			require.NoError(t, os.Symlink("../target", filepath.Join(dir, "current")))
			require.NoError(t, os.Symlink("/opt/links/current", original))
			assert.Equal(t, "active", c.get().Plugin)
			require.NoError(t, os.Chmod(dir, 0775))
			assert.Equal(t, "unknown", c.get().Plugin)
			require.NoError(t, os.Chmod(dir, 0755))
			require.NoError(t, os.Chmod(target, 0664))
			assert.Equal(t, "unknown", c.get().Plugin)
			require.NoError(t, os.Remove(target))
			require.NoError(t, os.Symlink(name, target))
			assert.Equal(t, "unknown", c.get().Plugin)
		})
	}
}

func TestSudoFileOwnership(t *testing.T) {
	c := sudoFixture(t)
	// Use a direct child so the only ownership check is on the file.
	sudoFile(t, c, "/alpacon_approval.so", "module", 0644)
	_, _, err := c.trustedFile("/alpacon_approval.so")
	require.NoError(t, err)
	c.uid++
	_, _, err = c.trustedFile("/alpacon_approval.so")
	assert.ErrorIs(t, err, os.ErrPermission)
}

func TestSudoSelectionAndRefresh(t *testing.T) {
	c := sudoFixture(t)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("LC_ALL", "es_ES.UTF-8")
	t.Setenv("ALPAMON_TEST_MARKER", "present")
	const stub = `#!/bin/sh
[ "$#" = 1 ] && [ "$1" = "-V" ] && [ -z "$ALPAMON_TEST_MARKER" ] || exit 1
[ "$LC_ALL" = C ] || { echo "Sudo Versión 1.9"; exit 0; }
echo "sudo-rs 0.2.13"
echo ran >> "$0.log"
`
	target := sudoFile(t, c, "/opt/sudo-rs", stub, 0755)
	alt := filepath.Join(c.root, "/etc/alternatives/sudo")
	require.NoError(t, os.MkdirAll(filepath.Dir(alt), 0755))
	require.NoError(t, os.Symlink("/opt/sudo-rs", alt))
	first := filepath.Join(c.root, "/usr/local/bin/sudo")
	require.NoError(t, os.MkdirAll(filepath.Dir(first), 0755))
	require.NoError(t, os.Symlink("../../../etc/alternatives/sudo", first))
	got := c.get()
	require.Equal(t, "sudo-rs", got.Kind)
	got.Kind = "changed"
	assert.Equal(t, "sudo-rs", c.get().Kind)
	data, err := os.ReadFile(target + ".log")
	require.NoError(t, err)
	assert.Equal(t, "ran\nran\n", string(data))
	sudoFile(t, c, "/opt/sudo-rs", "#!/bin/sh\necho 'Sudo version 1.8.31'\n", 0755)
	assert.Equal(t, "1.8.31", c.get().Version)
	require.NoError(t, os.Chmod(target, 0777))
	assert.Equal(t, "unknown", c.get().Kind)
	require.NoError(t, os.Remove(first))
	assert.Equal(t, "sudo", c.get().Kind)
	require.NoError(t, os.Symlink("sudo", first))
	assert.Equal(t, "unknown", c.get().Kind)
	require.NoError(t, os.Remove(first))
	require.NoError(t, os.Remove(filepath.Join(c.root, "/usr/bin/sudo")))
	assert.Equal(t, &SudoReport{Schema: 1, Kind: "none", Plugin: "inactive", Reason: "not_supported"}, c.get())
}

func TestSudoSearchPath(t *testing.T) {
	c := sudoFixture(t)
	local := filepath.Join(c.root, "usr/local")
	require.NoError(t, os.MkdirAll(filepath.Join(local, "bin"), 0755))
	require.NoError(t, os.Chmod(local, 0775))
	assert.Equal(t, "sudo", c.get().Kind, "empty writable prefix")
	first := sudoFile(t, c, "/usr/local/bin/sudo", "#!/bin/sh\necho 'sudo-rs 1.0'\n", 0755)
	assert.Equal(t, "unknown", c.get().Kind, "unsafe candidate must stop the search")
	require.NoError(t, os.Chmod(local, 0755))
	require.NoError(t, os.Chmod(first, 0644))
	assert.Equal(t, "sudo", c.get().Kind, "non-executable candidate")
}

func TestSudoOverlappingReports(t *testing.T) {
	c := sudoFixture(t)
	bin := sudoFile(t, c, "/usr/bin/sudo", `#!/bin/sh
echo ran >> "$0.log"
/bin/sleep 0.3
echo 'Sudo version 1.9'
`, 0755)
	first := make(chan *SudoReport, 1)
	go func() { first <- c.get() }()
	require.Eventually(t, func() bool {
		_, err := os.Stat(bin + ".log")
		return err == nil
	}, time.Second, time.Millisecond)
	second := c.get()
	got := <-first
	require.Equal(t, "active", got.Plugin)
	assert.Equal(t, got, second)
	assert.NotSame(t, got, second)
	data, err := os.ReadFile(bin + ".log")
	require.NoError(t, err)
	assert.Equal(t, "ran\n", string(data))
}

func TestSudoChildHoldsStdout(t *testing.T) {
	c := sudoFixture(t)
	sudoFile(t, c, "/usr/bin/sudo", "#!/bin/sh\necho 'Sudo version 1.9'\n/bin/sleep 2 &\n", 0755)
	start := time.Now()
	got := c.get()
	assert.Less(t, time.Since(start), 1500*time.Millisecond)
	assert.Equal(t, "unknown", got.Plugin)
}

func TestSudoProbeFailure(t *testing.T) {
	c := sudoFixture(t)
	sudoFile(t, c, "/usr/local/bin/sudo", "#!/bin/sh\necho 'Sudo version 1.9'\nexit 1\n", 0755)
	assert.Equal(t, "unknown", c.get().Plugin)
	sudoFile(t, c, "/usr/local/bin/sudo", "#!/bin/sh\necho 'Sudo version 1.9'\nexec /bin/sleep 30\n", 0755)
	c.timeout = 100 * time.Millisecond
	start := time.Now()
	got := c.get()
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, elapsed, c.timeout)
	assert.Less(t, elapsed, time.Second)
	assert.Equal(t, &SudoReport{Schema: 1, Kind: "unknown", Plugin: "unknown"}, got)
}

func sudoFixture(t *testing.T) *sudoCollector {
	t.Helper()
	c := &sudoCollector{root: t.TempDir(), uid: uint32(os.Getuid()), timeout: 2 * time.Second}
	sudoFile(t, c, "/usr/bin/sudo", "#!/bin/sh\necho 'Sudo version 1.9.15p5'\n", 0755)
	sudoFile(t, c, "/etc/sudo.conf", pluginLine, 0644)
	sudoFile(t, c, modulePath, "module", 0644)
	return c
}

func sudoFile(t *testing.T, c *sudoCollector, name, contents string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(c.root, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
	require.NoError(t, os.WriteFile(path, []byte(contents), mode))
	return path
}
