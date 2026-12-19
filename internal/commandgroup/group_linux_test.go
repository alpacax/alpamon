package commandgroup

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigureAndFallback(t *testing.T) {
	file, err := os.Open(t.TempDir())
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	cmd := &exec.Cmd{SysProcAttr: &syscall.SysProcAttr{Setsid: true}}
	Configure(context.WithValue(t.Context(), groupKey{}, file), cmd)
	require.True(t, cmd.SysProcAttr.UseCgroupFD)
	assert.Equal(t, int(file.Fd()), cmd.SysProcAttr.CgroupFD)
	assert.False(t, Unsupported(cmd, &os.PathError{Op: "fork/exec", Err: syscall.EIO}))
	assert.True(t, Unsupported(cmd, &os.PathError{Op: "fork/exec", Err: syscall.ENOSYS}))
	assert.False(t, cmd.SysProcAttr.UseCgroupFD)
	assert.True(t, cmd.SysProcAttr.Setsid)
}

func TestExtendedCloneFallback(t *testing.T) {
	cmd := &exec.Cmd{SysProcAttr: &syscall.SysProcAttr{UseCgroupFD: true}}
	require.True(t, Unsupported(cmd, &os.PathError{Op: "fork/exec", Err: syscall.E2BIG}))
	assert.False(t, cmd.SysProcAttr.UseCgroupFD)
}

func TestPrepareWithoutCleanupMarker(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "cgroup.controllers"), nil, 0600))
	ctx, group, finish := prepare(t.Context(), "/", root, "", os.MkdirTemp)
	defer finish()
	require.NotEmpty(t, group)
	cmd := &exec.Cmd{SysProcAttr: &syscall.SysProcAttr{}}
	Configure(ctx, cmd)
	assert.True(t, cmd.SysProcAttr.UseCgroupFD)
}

func TestPrepareFallback(t *testing.T) {
	for _, tc := range []struct {
		name, groupFile         string
		controllers, wantCreate bool
	}{
		{"legacy hierarchy", "1:name=systemd:/agent", true, false},
		{"missing controllers", "0::/agent", false, false},
		{"read-only hierarchy", "0::/agent", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(root, "agent"), 0700))
			if tc.controllers {
				require.NoError(t, os.WriteFile(filepath.Join(root, "agent", "cgroup.controllers"), nil, 0600))
			}
			created := false
			ctx, group, finish := prepare(t.Context(), unifiedPath(tc.groupFile), root, ownershipAttribute, func(string, string) (string, error) { created = true; return "", syscall.EROFS })
			defer finish()
			assert.Equal(t, tc.wantCreate, created)
			assert.Empty(t, group)
			assert.Nil(t, ctx.Value(groupKey{}))
		})
	}
}

func TestCleanupEmptyOwnedGroups(t *testing.T) {
	base := t.TempDir()
	const attribute = "user.alpamon.test"
	empty := filepath.Join(base, prefix+"empty")
	busy := filepath.Join(base, prefix+"busy")
	foreign := filepath.Join(base, prefix+"foreign")
	for _, dir := range []string{empty, busy, foreign} {
		require.NoError(t, os.Mkdir(dir, 0700))
	}
	for _, dir := range []string{empty, busy} {
		require.NoError(t, unix.Setxattr(dir, attribute, []byte{1}, unix.XATTR_CREATE))
	}
	require.NoError(t, os.Mkdir(filepath.Join(busy, "child"), 0700))
	cleanupEmpty(base, attribute)
	_, err := os.Stat(empty)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.DirExists(t, busy)
	assert.DirExists(t, foreign)
}

func TestRetiredGroupNameIsNotReused(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "cgroup.controllers"), nil, 0600))
	_, oldGroup, retire := prepare(t.Context(), "/", root, "", os.MkdirTemp)
	require.NotEmpty(t, oldGroup)
	retire()

	_, newGroup, finish := prepare(t.Context(), "/", root, "", os.MkdirTemp)
	defer finish()
	require.NotEmpty(t, newGroup)
	assert.NotEqual(t, oldGroup, newGroup)
}

func TestCommandGroupAtNamespaceRoot(t *testing.T) {
	assert.True(t, ContainsCommandGroup("/", "/alpamon-command-x"))
	assert.True(t, ContainsCommandGroup("/", "/alpamon-command-x/child"))
	assert.False(t, ContainsCommandGroup("/", "/other/alpamon-command-x"))
	assert.False(t, ContainsCommandGroup("", "/alpamon-command-x"))
	assert.False(t, ContainsCommandGroup("/agent", "/agent2/alpamon-command-x"))
}

func TestOwnsRememberedGroup(t *testing.T) {
	const group = "/agent/alpamon-command-fixture"
	dir := filepath.Join("/sys/fs/cgroup", group)
	unmarked.Store(dir, struct{}{})
	t.Cleanup(func() { unmarked.Delete(dir) })
	assert.Equal(t, group, Owner(group))
	assert.Equal(t, group, Owner(group+"/worker"))
}

func TestCommandGroupMarker(t *testing.T) {
	root := t.TempDir()
	const attribute = "user.alpamon.test"
	const group = "/old/agent/alpamon-command-x"
	dir := filepath.Join(root, group)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "worker", prefix+"nested"), 0700))
	assert.Empty(t, owner(root, group, attribute))
	for _, value := range [][]byte{{0}, {1, 0}, {1}} {
		require.NoError(t, unix.Setxattr(dir, attribute, value, 0))
		want := ""
		if len(value) == 1 && value[0] == 1 {
			want = group
		}
		assert.Equal(t, want, owner(root, group, attribute))
		assert.Equal(t, want, owner(root, group+"/worker/"+prefix+"nested", attribute))
	}
	assert.Empty(t, owner(root, group+"2", attribute))
	assert.Empty(t, owner(root, group+"/../alpamon-command-x", attribute))
	assert.Empty(t, owner(root, "old/agent/alpamon-command-x", attribute))
}

func TestGroupWithoutMarkerDuringCleanup(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "cgroup.controllers"), nil, 0600))
	_, group, finish := prepare(t.Context(), "/", root, "", os.MkdirTemp)
	require.NotEmpty(t, group)
	child := filepath.Join(root, group, "worker")
	require.NoError(t, os.Mkdir(child, 0700))
	assert.Equal(t, group, owner(root, group, ""))
	assert.Equal(t, group, owner(root, group+"/worker", ""))
	assert.Empty(t, owner(root, group+"2", ""))
	finish()
	assert.Equal(t, group, owner(root, group, ""))
	require.NoError(t, os.Remove(child))
	_, _, cleanup := prepare(t.Context(), "/", root, "", os.MkdirTemp)
	defer cleanup()
	assert.Empty(t, owner(root, group, ""))
}

func captureGroupWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var output bytes.Buffer
	logger := log.Logger
	log.Logger = zerolog.New(&output)
	groupWarning = sync.Once{}
	t.Cleanup(func() {
		log.Logger = logger
		groupWarning = sync.Once{}
	})
	return &output
}

func TestLegacyGroupStartupWarning(t *testing.T) {
	output := captureGroupWarnings(t)
	parent := unifiedPath("1:name=systemd:/system.slice/alpamon.service\n")
	cleanupForParent(parent)
	cleanupForParent(parent)
	assert.Equal(t, 1, bytes.Count(output.Bytes(), []byte(`"level":"warn"`)))
	assert.Contains(t, output.String(), "cgroup v2")
}

func TestGroupStartFallback(t *testing.T) {
	const attribute = "user.alpamon.test"
	output := captureGroupWarnings(t)
	for _, failure := range []syscall.Errno{syscall.EIO, syscall.EPERM} {
		root := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(root, "cgroup.controllers"), nil, 0600))
		ctx, group, finish := prepare(t.Context(), "/", root, attribute, os.MkdirTemp)
		require.NotEmpty(t, group)
		require.Empty(t, output.String())
		fallback := false
		ctx = WithGroupFallback(ctx, func() { fallback = true })
		cmd := exec.CommandContext(ctx, "true")
		Configure(ctx, cmd)
		attempts := 0
		_, err := StartCommand(ctx, cmd, func(c *exec.Cmd) error {
			attempts++
			if c.SysProcAttr.UseCgroupFD {
				return &os.PathError{Op: "fork/exec", Err: failure}
			}
			return nil
		})
		if failure == syscall.EPERM {
			require.NoError(t, err)
			assert.True(t, fallback)
			assert.Equal(t, 2, attempts)
		} else {
			assert.ErrorIs(t, err, failure)
			assert.False(t, fallback)
			assert.Equal(t, 1, attempts)
		}
		finish()
		assert.Empty(t, owner(root, group, attribute))
	}
	assert.Equal(t, 1, bytes.Count(output.Bytes(), []byte(`"level":"warn"`)))
}
