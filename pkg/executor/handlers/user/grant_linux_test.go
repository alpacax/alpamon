package user

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnAccountCommandDoesNotStartAfterItsConnection(t *testing.T) {
	const ended = "the connection that delivered the command ended before it started"
	previous := utils.PlatformLike
	utils.PlatformLike = "debian"
	t.Cleanup(func() { utils.PlatformLike = previous })
	uid := common.OptionalUint64{Value: 1001, Present: true}

	for name, tc := range map[string]struct {
		cmd    string
		args   common.CommandArgs
		absent bool
	}{
		"lock":               {"lockuser", common.CommandArgs{Username: "deploy", UID: 1001, LockUID: uid}, false},
		"unlock":             {"unlockuser", common.CommandArgs{Username: "deploy", UID: 1001, LockUID: uid}, false},
		"archive and delete": {"deluser", common.CommandArgs{Username: "deploy"}, false},
		"delete, absent":     {"deluser", common.CommandArgs{Username: "deploy"}, true},
		"modify":             {"moduser", common.CommandArgs{Username: "deploy", Comment: "x", Groupnames: []string{"ops"}}, false},
	} {
		for _, when := range []string{"before the handler", "while it waits", "right before the first change"} {
			t.Run(name+", "+when, func(t *testing.T) {
				lease := &agentlease.Lease{}
				lease.Protect()
				grant := lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
				f := newLockFixture(t)
				state := filepath.Join(t.TempDir(), "state.json")
				f.l.store.path = state
				f.l.scanProcesses = func(uint64, map[int]accountProcess) ([]accountProcess, error) { return nil, nil }
				executor := &startingExecutor{lockCommandExecutor: f.exec}
				if when == "right before the first change" {
					executor.grant = grant
				}
				f.h.Executor = executor
				home := filepath.Join(f.h.homeRoot, "deploy")
				require.NoError(t, os.Mkdir(home, 0o700))
				lookup := common.ExistingUserLookup("1001")
				if tc.absent {
					lookup = common.AbsentUserLookup
				}
				f.h.lookupUser = func(name string) (*user.User, error) {
					if when == "right before the first change" {
						grant.End()
					}
					return lookup(name)
				}
				if when == "before the handler" {
					grant.End()
				}
				if when == "while it waits" {
					accountLockGate <- struct{}{}
					time.AfterFunc(20*time.Millisecond, func() {
						grant.End()
						<-accountLockGate
					})
				}
				code, output, err := f.h.Execute(agentlease.WithGrant(t.Context(), grant), tc.cmd, &tc.args)
				if err != nil {
					require.ErrorIs(t, err, agentlease.ErrEnded)
				}
				assert.Equal(t, 1, code)
				assert.Equal(t, ended, output)
				assert.Empty(t, f.exec.GetExecutedCommands())
				assert.NoFileExists(t, state)
				assert.DirExists(t, home)
			})
		}
	}
}

// startingExecutor checks the connection as a process is launched, like the real
// executor. The connection of grant ends right before that.
type startingExecutor struct {
	*lockCommandExecutor
	grant *agentlease.Grant
}

func (e *startingExecutor) Run(ctx context.Context, name string, args ...string) (int, string, error) {
	e.grant.End()
	if err := agentlease.CheckStart(ctx); err != nil {
		return 1, err.Error(), err
	}
	agentlease.Started(ctx)
	return e.lockCommandExecutor.Run(ctx, name, args...)
}

func TestAnAccountCommandDoesNotStartWhenItsConnectionEndsAtTheLaunch(t *testing.T) {
	previous := utils.PlatformLike
	utils.PlatformLike = "debian"
	t.Cleanup(func() { utils.PlatformLike = previous })
	uid := common.OptionalUint64{Value: 1001, Present: true}
	keep := "keep"
	saved := func(t *testing.T, f *lockFixture) {
		require.NoError(t, f.l.store.save(map[string]accountLockState{"deploy": {UID: 1001, Expiry: "21000", Locked: true}}))
	}

	for name, tc := range map[string]struct {
		cmd   string
		args  common.CommandArgs
		setup func(*testing.T, *lockFixture)
	}{
		"delete, home kept":       {"deluser", common.CommandArgs{Username: "deploy", Home: &keep}, nil},
		"delete, nothing to move": {"deluser", common.CommandArgs{Username: "deploy"}, nil},
		"delete, archive skipped": {"deluser", common.CommandArgs{Username: "deploy"}, func(t *testing.T, f *lockFixture) {
			outside := t.TempDir()
			f.h.lookupUser = func(name string) (*user.User, error) {
				return &user.User{Username: name, Uid: "1001", HomeDir: outside}, nil
			}
		}},
		"modify": {"moduser", common.CommandArgs{Username: "deploy", Comment: "x", Groupnames: []string{"ops"}}, nil},
		"unlock": {"unlockuser", common.CommandArgs{Username: "deploy", UID: 1001, LockUID: uid}, saved},
		"lock without a readable state": {"lockuser", common.CommandArgs{Username: "deploy", UID: 1001, LockUID: uid}, func(t *testing.T, f *lockFixture) {
			saved(t, f)
			require.NoError(t, os.Chmod(f.l.store.path, 0o644))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			lease := &agentlease.Lease{}
			lease.Protect()
			grant := lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
			f := newLockFixture(t)
			f.l.scanProcesses = func(uint64, map[int]accountProcess) ([]accountProcess, error) { return nil, nil }
			f.h.lookupUser = func(name string) (*user.User, error) {
				return &user.User{Username: name, Uid: "1001", HomeDir: filepath.Join(f.h.homeRoot, name)}, nil
			}
			if tc.setup != nil {
				tc.setup(t, f)
			}
			before, _ := os.ReadFile(f.l.store.path)
			f.h.Executor = &startingExecutor{f.exec, grant}

			code, output, err := f.h.Execute(agentlease.WithGrant(t.Context(), grant), tc.cmd, &tc.args)
			if err != nil {
				require.ErrorIs(t, err, agentlease.ErrEnded)
			}
			assert.Equal(t, 1, code)
			assert.Contains(t, output, agentlease.ErrEnded.Error())
			assert.Empty(t, f.exec.GetExecutedCommands())
			assert.NoDirExists(t, f.l.files.markerDir)
			after, _ := os.ReadFile(f.l.store.path)
			assert.Equal(t, string(before), string(after))
		})
	}
}

func TestAHomeStaysWhenTheConnectionEndsBeforeItsMove(t *testing.T) {
	lease := &agentlease.Lease{}
	lease.Protect()
	grant := lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
	h, executor := newHomeTestHandler(t, "debian")
	home := filepath.Join(h.homeRoot, "alice")
	require.NoError(t, os.Mkdir(home, 0o700))
	setArchiveTestAccount(t, h, home)
	h.accountLocker.(*linuxAccountLocker).scanProcesses = func(uint64, map[int]accountProcess) ([]accountProcess, error) {
		grant.End() // while the agent looks for processes of the account
		return nil, nil
	}
	code, output, err := h.Execute(agentlease.WithGrant(t.Context(), grant), "deluser", &common.CommandArgs{Username: "alice"})
	require.NoError(t, err)
	assert.Equal(t, 1, code)
	assert.Equal(t, agentlease.ErrEnded.Error(), output)
	assert.DirExists(t, home)
	assert.Empty(t, executor.GetExecutedCommands())
}
