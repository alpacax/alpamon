package runner

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/commandgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestStartCommandWithoutCgroup(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.ENOSYS, syscall.EINVAL, syscall.EOPNOTSUPP, syscall.EPERM, syscall.EACCES, syscall.EBUSY, syscall.ENOENT} {
		t.Run(errno.Error(), func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "/bin/true")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, UseCgroupFD: true, CgroupFD: 123}
			calls := 0
			started, err := commandgroup.StartCommand(t.Context(), cmd, func(c *exec.Cmd) error {
				calls++
				if calls == 1 {
					return &os.PathError{Op: "fork/exec", Err: errno}
				}
				require.False(t, c.SysProcAttr.UseCgroupFD)
				assert.True(t, c.SysProcAttr.Setsid)
				return c.Start()
			})
			require.NoError(t, err)
			defer func() { assert.NoError(t, started.Wait()) }()
			am := newTestAuthManager()
			pid := started.Process.Pid
			am.registerStartedCommand(pid, "command-id", "alice", "/agent/alpamon-command-test")
			sid, err := unix.Getsid(pid)
			require.NoError(t, err)
			for _, identity := range []sudoIdentity{
				{sid: sid, sidOK: true, group: "/local"},
				{parent: pid, group: "/local"},
				{group: "/local", ancestors: []int{pid}},
			} {
				release, found := am.lookupSessionLocked(identity.sid, identity.sidOK, identity.parent)
				_, session, managed, fence, _ := am.selectSudoRequest(t.Context(), pid, identity.parent, sudoPeerBinding{},
					func(int, int, sudoPeerBinding) sudoIdentity { return identity }, nil)
				am.mu.Unlock()
				assert.Equal(t, release, session)
				assert.Equal(t, found, managed)
				assert.Nil(t, fence)
			}
			assert.Equal(t, 2, calls)
		})
	}
}

func TestTerminalStartRetryUsesANewTerminal(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "test -t 0 && test -t 1 && test -t 2")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: 123}
	var ptmx *os.File
	calls := 0
	started, err := commandgroup.StartCommand(t.Context(), cmd, func(c *exec.Cmd) error {
		calls++
		var err error
		if calls > 1 {
			ptmx, err = startTerminal(c, nil)
			return err
		}
		path, attr := c.Path, c.SysProcAttr
		c.Path, c.SysProcAttr = filepath.Join(t.TempDir(), "missing"), nil
		_, err = startTerminal(c, nil)
		c.Path, c.SysProcAttr = path, attr
		return err
	})
	require.NoError(t, err)
	defer func() { _ = ptmx.Close() }()
	assert.Equal(t, 2, calls)
	assert.NoError(t, started.Wait())
}

func TestPrepareCommandSessionPublishesOnReleaseHook(t *testing.T) {
	am := newTestAuthManager()
	previous := SwapAuthManager(am)
	t.Cleanup(func() { SwapAuthManager(previous) })
	ctx, observerHook, finish := PrepareCommandSession(t.Context(), "command", "alice")
	t.Cleanup(finish)
	ctx = commandgroup.PrepareAdmitted(ctx)
	const pid = 70
	publish := commandgroup.ReleasePublication(ctx)
	require.NotNil(t, publish, "a late PID hook cannot serve the release lookup")
	publish(pid)
	before, ok := am.LookupPID(pid)
	require.True(t, ok, "the PID must be visible before the observer")
	assert.Equal(t, "command", before.CommandID)
	observerHook(pid)
	after, ok := am.LookupPID(pid)
	require.True(t, ok)
	assert.Equal(t, before, after)
}
