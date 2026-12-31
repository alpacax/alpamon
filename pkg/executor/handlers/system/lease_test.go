//go:build !windows

package system

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/leasetest"
	"github.com/alpacax/alpamon/v2/pkg/updater"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/require"
)

func TestTheEndOfTheConnectionStopsOnlyUnstartedCommands(t *testing.T) {
	setAptSourcesDir(t, t.TempDir())
	previousLock := updater.UpgradeLockPath
	updater.UpgradeLockPath = filepath.Join(t.TempDir(), "upgrade.lock")
	t.Cleanup(func() { updater.UpgradeLockPath = previousLock })

	type prepare func(t *testing.T, h *pinnedHarness)
	situation := func(name, manager string, command common.CommandType, args common.CommandArgs, prepares ...prepare) leasetest.Case {
		return leasetest.Case{Name: name + " " + manager, Command: command, Setup: func(t *testing.T, executor *leasetest.Executor) leasetest.Run {
			h := newPinnedHarness(t, manager)
			h.exec.SetResult("apt-mark showhold", 0, "", nil)
			h.exec.SetResult("zypper --non-interactive locks", 0, "", nil)
			h.exec.SetResult("zypper --non-interactive lr --export -", 0, "[alpamon]\nenabled=1\nbaseurl=https://packagecloud.io/alpacax/alpamon/opensuse\n", nil)
			h.exec.SetResult("apt-cache madison alpamon", 0, madisonOutput, nil)
			h.exec.SetResult("brew list --formula -1", 0, "alpamon\nother", nil)
			h.exec.SetResult("brew list --pinned", 0, "", nil)
			executor.Next, h.handler.Executor = &rpmSequence{h.exec, []string{"2.4.0", "2.5.0"}}, executor
			if manager == utils.PkgApt {
				executor.Next = &sequencedExecutor{h.exec, []string{"2.4.0", "2.5.0"}}
			}
			if manager == utils.PkgYum && command == common.Upgrade { // it asks once more, for the direction
				executor.Next = &rpmSequence{h.exec, []string{"2.4.0", "2.4.0", "2.5.0"}}
			}
			var updates int
			h.handler.selfUpdateFn = func(ctx context.Context, _ string, _ updater.Options) error {
				if err := agentlease.Begin(ctx); err != nil {
					return err
				}
				updates++
				return nil
			}
			h.handler.pinnedUpdateFn = func(ctx context.Context, _ updater.PinnedRequest, _ updater.Options) error {
				return h.handler.selfUpdateFn(ctx, "", updater.Options{})
			}
			h.handler.uninstallDone = make(chan struct{})
			t.Cleanup(updater.ReleaseSelfUpdateLatch) // a finished update keeps it for the restart
			for _, prepare := range prepares {
				prepare(t, h)
			}
			args := args
			return leasetest.Run{Handler: h.handler, Args: &args,
				State: func() []string {
					return append(leasetest.Files(t, filepath.Dir(updater.MarkerPath())),
						fmt.Sprintf("%d updates, service manager %+v, agent %+v, %d removals from the console", updates, *h.sm, *h.ws, len(h.api.DeleteCalls)))
				},
				Settle: func() { time.Sleep(poolDrainWait) },
			}
		}}
	}
	pinned := common.CommandArgs{Upgrade: &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-1"}}
	refused := func(t *testing.T, _ *pinnedHarness) { upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing") }
	stale := func(t *testing.T, _ *pinnedHarness) {
		require.NoError(t, updater.WritePending(&updater.PendingUpgrade{AttemptID: "att-0", FromVersion: "2.3.0", ToVersion: "2.4.0",
			Method: updater.MethodPackage, PackageManager: utils.PackageManager, PreviousPackageVersion: "2.3.0", GuardUnit: "alpamon-upgrade-guard-1",
			StartedAt: time.Now().AddDate(0, 0, -30), Deadline: time.Now().AddDate(0, 0, -30).Add(time.Hour)}))
	}
	recorded := func(state updater.PackageHoldState, list, output string) prepare {
		return func(t *testing.T, h *pinnedHarness) {
			require.NoError(t, updater.SetPackageHold(state))
			h.exec.SetResult(list, 0, output, nil)
		}
	}
	cases := []leasetest.Case{
		situation("pinned", utils.PkgApt, common.Upgrade, pinned),
		situation("pinned", utils.PkgYum, common.Upgrade, pinned),
		situation("pinned", utils.PkgZypper, common.Upgrade, pinned),
		situation("pinned", utils.PkgNone, common.Upgrade, pinned),
		situation("pinned after an abandoned one", utils.PkgApt, common.Upgrade, pinned, stale),
		situation("pinned after an interrupted update", utils.PkgApt, common.Upgrade, pinned, recorded(updater.HoldConfirmed, "apt-mark showhold", "alpamon")),
		situation("pinned after a finished update", utils.PkgApt, common.Upgrade, pinned, recorded(updater.HoldStarted, "apt-mark showhold", "")),
		situation("latest", utils.PkgApt, common.Upgrade, common.CommandArgs{}),
		situation("latest", utils.PkgYum, common.Upgrade, common.CommandArgs{}),
		situation("latest", utils.PkgZypper, common.Upgrade, common.CommandArgs{}),
		situation("latest", utils.PkgNone, common.Upgrade, common.CommandArgs{}),
		situation("latest after an abandoned one", utils.PkgApt, common.Upgrade, common.CommandArgs{}, stale),
		situation("latest after an interrupted update", utils.PkgZypper, common.Upgrade, common.CommandArgs{},
			recorded(updater.HoldConfirmed, "zypper --non-interactive locks", "1 | alpamon | package | (any)")),
		situation("agent", utils.PkgApt, common.Restart, common.CommandArgs{}),
		situation("collector", utils.PkgApt, common.Restart, common.CommandArgs{Target: "collector"}),
		situation("agent", utils.PkgApt, common.Quit, common.CommandArgs{}),
		situation("server", utils.PkgApt, common.Reboot, common.CommandArgs{}),
		situation("server", utils.PkgApt, common.Shutdown, common.CommandArgs{}),
		situation("agent", utils.PkgApt, common.ByeBye, common.CommandArgs{}),
	}
	for _, manager := range []string{utils.PkgApt, utils.PkgYum, utils.PkgZypper, utils.PkgBrew} {
		cases = append(cases, situation("all packages", manager, common.Update, common.CommandArgs{}),
			situation("all other packages", manager, common.Update, common.CommandArgs{}, refused))
	}
	unknown := func(line string) prepare {
		return func(_ *testing.T, h *pinnedHarness) { h.exec.SetResult(line, 1, "", nil) }
	}
	cases = append(cases,
		situation("with unknown holds", utils.PkgApt, common.Update, common.CommandArgs{}, refused, unknown("apt-mark showhold")),
		situation("with unknown holds", utils.PkgZypper, common.Update, common.CommandArgs{}, refused, unknown("zypper --non-interactive locks")),
		situation("with unknown holds", utils.PkgBrew, common.Update, common.CommandArgs{}, refused, unknown("brew list --pinned")))
	cases = append(cases, situation("without a hold", utils.PkgBrew, common.Update, common.CommandArgs{}, refused, func(_ *testing.T, h *pinnedHarness) {
		h.exec.SetResult("brew pin alpamon", 1, "", nil)
		h.exec.SetResult("sh -c brew outdated --quiet 2>/dev/null", 0, "alpamon\nother\n", nil)
	}))
	leasetest.Check(t, newPinnedHarness(t, utils.PkgApt).handler, nil, cases)
}
