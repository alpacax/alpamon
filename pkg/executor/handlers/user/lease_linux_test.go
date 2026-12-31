package user

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/leasetest"
	"github.com/alpacax/alpamon/v2/pkg/executor/services"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/require"
)

func TestTheEndOfTheConnectionStopsOnlyUnstartedCommands(t *testing.T) {
	previous := utils.PlatformLike
	t.Cleanup(func() { utils.PlatformLike = previous })
	keep := "keep"

	add := func(name, platform string, change func(*common.CommandArgs)) leasetest.Case {
		return leasetest.Case{Name: name, Command: common.AddUser, Setup: func(t *testing.T, executor *leasetest.Executor) leasetest.Run {
			h, mock := newHomeTestHandler(t, platform)
			executor.Next, h.Executor = mock, executor
			h.lookupGroup = common.AbsentGroupLookup
			h.readAccountFile = func(string) ([]byte, error) { return nil, nil }
			h.groupService = services.NewDefaultGroupService(executor)
			args := &common.CommandArgs{Username: "alice", UID: 1001, GID: 1001, Comment: "Alice", Shell: "/bin/bash", Groupname: "alice",
				HomeDirectory: filepath.Join(h.homeRoot, "alice"), Groups: []uint64{0}}
			if change != nil {
				change(args)
			}
			return leasetest.Run{Handler: h, Args: args}
		}}
	}
	remove := func(name string, prepare func(t *testing.T, h *UserHandler, mock *common.MockCommandExecutor, args *common.CommandArgs)) leasetest.Case {
		return leasetest.Case{Name: name, Command: common.DelUser, Setup: func(t *testing.T, executor *leasetest.Executor) leasetest.Run {
			h, mock := newHomeTestHandler(t, "debian")
			executor.Next, h.Executor = mock, executor
			home := filepath.Join(h.homeRoot, "alice")
			require.NoError(t, os.Mkdir(home, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(home, "file"), []byte("saved"), 0o600))
			setArchiveTestAccount(t, h, home)
			h.chownHome = func(context.Context, int, string, int, int, int) (int, error) {
				executor.Changed()
				return 0, nil
			}
			locker := h.accountLocker.(*linuxAccountLocker)
			locker.systemd = func() bool { return true }
			locker.stat = func(string) (os.FileInfo, error) { return os.Stat("/bin/sh") }
			require.NoError(t, locker.store.save(map[string]accountLockState{"alice": {UID: 1001, Locked: true}}))
			args := &common.CommandArgs{Username: "alice", ArchiveTo: archivePrefix + "alice_2026-11-20T01:02:03Z"}
			if prepare != nil {
				prepare(t, h, mock, args)
			}
			return leasetest.Run{Handler: h, Args: args, State: func() []string {
				return leasetest.Files(t, h.homeRoot, locker.store.path)
			}}
		}}
	}
	// A deletion that moved the home, but failed to delete the account.
	interrupted := func(t *testing.T, h *UserHandler, mock *common.MockCommandExecutor, args *common.CommandArgs) {
		mock.SetResult("/usr/sbin/userdel alice", 1, "", nil)
		code, output, err := h.Execute(t.Context(), "deluser", args)
		require.NoError(t, err)
		require.Equal(t, 1, code)
		require.Contains(t, output, "home archived")
		mock.SetResult("/usr/sbin/userdel alice", 0, "", nil)
	}
	lock := func(name string, command common.CommandType, locked, cleaning bool) leasetest.Case {
		return leasetest.Case{Name: name, Command: command, Setup: func(t *testing.T, executor *leasetest.Executor) leasetest.Run {
			f := newLockFixture(t)
			utils.PlatformLike = "debian"
			executor.Next, f.h.Executor = f.exec, executor
			f.l.systemd = func() bool { return true }
			f.files["/var/lib/systemd/linger/deploy"] = ""
			f.exec.SetResult("/usr/bin/systemctl list-unit-files --type=service --no-legend", 0, "deploy.service enabled\nweb.service enabled\nweb.socket enabled\n", nil)
			f.exec.properties["deploy.service"] = map[string]string{"User": "deploy", "ActiveState": "active"}
			f.exec.properties["web.service"] = map[string]string{"User": "1001", "ActiveState": "active"}
			f.exec.SetResult("/usr/bin/loginctl terminate-user -- 1001", 1, "", nil)
			f.exec.SetResult("/usr/bin/loginctl list-users --no-legend --no-pager", 0, "", nil)
			args := &common.CommandArgs{Username: "deploy", UID: 1001, LockUID: common.OptionalUint64{Value: 1001, Present: true}}
			if locked {
				code, output, err := f.h.Execute(t.Context(), "lockuser", args)
				require.NoError(t, err)
				require.Zero(t, code, output)
			}
			if cleaning { // an unlock that restored the account, but not yet the files
				states, err := f.l.store.load()
				require.NoError(t, err)
				state := states["deploy"]
				state.CleanupPending, state.MarkerPending = true, true
				states["deploy"] = state
				require.NoError(t, f.l.store.save(states))
			}
			return leasetest.Run{Handler: f.h, Args: args, State: func() []string {
				return leasetest.Files(t, append([]string{f.l.store.path, f.l.files.markerDir}, f.l.files.unitDirs...)...)
			}}
		}}
	}

	leasetest.Check(t, NewUserHandler(nil, nil, nil), nil, []leasetest.Case{
		add("debian", "debian", nil),
		add("rhel", "rhel", nil),
		add("a service account", "debian", func(args *common.CommandArgs) {
			args.UID, args.GID, args.HomeDirectory, args.IsServiceAccount = 0, 0, "", true
		}),
		remove("with an archive", nil),
		remove("with a pending archive", interrupted),
		remove("without an archive", func(_ *testing.T, _ *UserHandler, _ *common.MockCommandExecutor, args *common.CommandArgs) {
			args.Home, args.ArchiveTo = &keep, ""
		}),
		remove("of a missing account with a pending archive", func(t *testing.T, h *UserHandler, mock *common.MockCommandExecutor, args *common.CommandArgs) {
			interrupted(t, h, mock, args)
			h.lookupUser = common.AbsentUserLookup
		}),
		remove("of a missing account", func(_ *testing.T, h *UserHandler, _ *common.MockCommandExecutor, _ *common.CommandArgs) {
			h.lookupUser = common.AbsentUserLookup
		}),
		{Name: "groups", Command: common.ModUser, Setup: func(t *testing.T, executor *leasetest.Executor) leasetest.Run {
			h, mock := newHomeTestHandler(t, "debian")
			executor.Next, h.Executor = mock, executor
			return leasetest.Run{Handler: h, Args: &common.CommandArgs{Username: "alice", Comment: strconv.Itoa(1), Groupnames: []string{"ops"}}}
		}},
		lock("a used account", common.LockUser, false, false),
		lock("a locked account", common.UnlockUser, true, false),
		lock("an account to clean up", common.UnlockUser, true, true),
	})
}
