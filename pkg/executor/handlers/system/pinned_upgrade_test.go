package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/pool"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/updater"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/alpacax/alpamon/v2/pkg/version"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const madisonOutput = `   alpamon |    2.6.0 | https://packages.example/any any/main amd64 Packages
   alpamon |    2.5.0 | https://packages.example/any any/main amd64 Packages
`

type pinnedHarness struct {
	exec     *common.MockCommandExecutor
	ws       *MockWSClient
	versions *MockVersionResolver
	api      *MockAPISession
	sm       *fakeServiceManager
	handler  *SystemHandler
}

func newPinnedHarness(t *testing.T, pkgManager string) *pinnedHarness {
	t.Helper()
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	t.Cleanup(func() { _ = workerPool.Shutdown(poolDrainWait) })
	t.Cleanup(ctxManager.Shutdown)

	t.Cleanup(updater.OverrideMarkerDir(t.TempDir()))
	// A release version: a marker only records release versions.
	origVersion := version.Version
	version.Version = "2.4.0"
	t.Cleanup(func() { version.Version = origVersion })
	origHasSystemd := hasSystemd
	hasSystemd = func() bool { return true }
	t.Cleanup(func() { hasSystemd = origHasSystemd })

	h := &pinnedHarness{
		exec:     common.NewMockCommandExecutor(t),
		ws:       &MockWSClient{},
		versions: &MockVersionResolver{LatestVersion: "v9.9.9"},
		api:      &MockAPISession{},
		sm:       &fakeServiceManager{},
	}
	h.handler = NewSystemHandler(h.exec, h.ws, ctxManager, workerPool, h.versions, h.api)
	h.handler.serviceManager = h.sm
	h.handler.selfUpdateFn = func(context.Context, string, updater.Options) error {
		t.Error("the legacy self-update must not run for a pinned target")
		return nil
	}
	h.handler.pinnedUpdateFn = func(context.Context, updater.PinnedRequest, updater.Options) error {
		t.Error("the tarball path must not run on a package-managed host")
		return nil
	}
	setPackageManagerAndID(t, pkgManager, "")
	return h
}

func (h *pinnedHarness) upgrade(t *testing.T, target *common.UpgradeTarget) (int, string, error) {
	t.Helper()
	return h.handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{Upgrade: target})
}

func (h *pinnedHarness) ran(program string, args ...string) bool {
	want := strings.Join(append([]string{program}, args...), " ")
	for _, c := range h.exec.GetExecutedCommands() {
		if strings.Join(append([]string{c.Name}, c.Args...), " ") == want {
			return true
		}
	}
	return false
}

func (h *pinnedHarness) lastReport(t *testing.T) updater.Report {
	t.Helper()
	posts := h.api.posts()
	require.NotEmpty(t, posts, "an upgrade report must be posted")
	last := posts[len(posts)-1]
	assert.Equal(t, updater.ReportURL, last.URL)
	r, ok := last.Body.(updater.Report)
	require.True(t, ok, "report body is %T", last.Body)
	return r
}

type fakeServiceManager struct {
	restarts   []time.Duration
	guards     []string
	disarmed   []string
	restartErr error
}

func (f *fakeServiceManager) ScheduleRestart(d time.Duration) error {
	if f.restartErr != nil {
		return f.restartErr
	}
	f.restarts = append(f.restarts, d)
	return nil
}

func (f *fakeServiceManager) ArmGuard(unit string, _ time.Duration, _ string) error {
	f.guards = append(f.guards, unit)
	return nil
}

func (f *fakeServiceManager) DisarmGuard(unit string) updater.GuardState {
	f.disarmed = append(f.disarmed, unit)
	return updater.GuardNotRun
}

type markerCheckingExecutor struct {
	*common.MockCommandExecutor
	markerAtInstall *updater.PendingUpgrade
}

func (e *markerCheckingExecutor) Exec(ctx context.Context, args []string, username, groupname string, env map[string]string, timeout time.Duration) (int, string, error) {
	if len(args) > 1 && args[0] == "apt-get" && args[1] == "install" {
		e.markerAtInstall, _ = updater.LoadPending()
	}
	return e.MockCommandExecutor.Exec(ctx, args, username, groupname, env, timeout)
}

// sequencedExecutor answers dpkg-query from a queue, so a test can model the
// package database before and after an install.
type sequencedExecutor struct {
	*common.MockCommandExecutor
	versions []string
}

func (e *sequencedExecutor) RunAsUser(ctx context.Context, username, name string, args ...string) (int, string, error) {
	if name == "dpkg-query" && len(e.versions) > 0 {
		v := e.versions[0]
		if len(e.versions) > 1 {
			e.versions = e.versions[1:]
		}
		_, _, _ = e.MockCommandExecutor.RunAsUser(ctx, username, name, args...)
		return 0, v, nil
	}
	return e.MockCommandExecutor.RunAsUser(ctx, username, name, args...)
}

type rpmSequence struct {
	*common.MockCommandExecutor
	versions []string
}

func (e *rpmSequence) RunAsUser(ctx context.Context, username, name string, args ...string) (int, string, error) {
	if name == "rpm" && len(e.versions) > 0 {
		v := e.versions[0]
		if len(e.versions) > 1 {
			e.versions = e.versions[1:]
		}
		return 0, v, nil
	}
	return e.MockCommandExecutor.RunAsUser(ctx, username, name, args...)
}

// TestSystemHandler_Upgrade_LegacyPathUnchanged pins the path every existing
// server drives: no target version, the GitHub lookup, no upgrade report, and
// update and install as separate commands.
func TestSystemHandler_Upgrade_LegacyPathUnchanged(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)

	exitCode, _, err := h.handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)

	assert.Equal(t, 1, h.versions.LatestCalls, "the legacy path still asks GitHub for the latest release")
	commands := h.exec.GetExecutedCommands()
	require.Len(t, commands, 2, "the update and install run as separate commands")
	assert.Equal(t, []string{"update", "-y", "-o", "Acquire::Retries=3"}, commands[0].Args)
	assert.Equal(t, "apt-get", commands[0].Name)
	assert.Equal(t, "apt-get", commands[1].Name)
	assert.Equal(t, []string{"install", "--only-upgrade", "alpamon", "-y", "-o", "Acquire::Retries=3", "-o", utils.AptLockTimeout}, commands[1].Args)
	assert.Empty(t, h.api.posts(), "the legacy path sends no upgrade report")
}

func TestSystemHandler_Upgrade_LegacySelfUpdateUnchanged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgBrew)
		var got string
		h.handler.selfUpdateFn = func(_ context.Context, v string, opts updater.Options) error {
			got = v
			assert.Equal(t, updater.Options{}, opts)
			return nil
		}

		exitCode, output, err := h.handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Equal(t, 0, exitCode)
		assert.Equal(t, "Updated to v9.9.9. Restarting...", output)
		assert.Equal(t, "v9.9.9", got)
		assert.Empty(t, h.api.posts())
	})
}

func TestSystemHandler_PinnedUpgrade_Apt(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	h.exec.SetResult("apt-cache madison alpamon", 0, madisonOutput, nil)
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.5.0", nil)

	exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-1"})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode, output)
	assert.Contains(t, output, "Installed alpamon 2.5.0")

	assert.Zero(t, h.versions.LatestCalls, "a pinned upgrade does not ask for the latest release")
	assert.True(t, h.ran("apt-get", "install", "-y", "--allow-downgrades", "-o", "Acquire::Retries=3", "-o", utils.AptLockTimeout, "alpamon=2.5.0"))
	assert.Nil(t, findLastExecuted(h.exec, "sh"), "the pinned install runs without a shell")

	assert.True(t, h.ran("systemctl", "stop", "alpamon-restart.timer"), "the package's own delayed restart is replaced")
	assert.Equal(t, []time.Duration{updater.RestartDelay}, h.sm.restarts, "restarted through the service manager")
	assert.False(t, h.ws.RestartCalled, "not re-executed in process")
	require.Len(t, h.sm.guards, 2, "armed before the install, re-armed after it")
	assert.Equal(t, h.sm.guards[:1], h.sm.disarmed, "the first guard is replaced")
	marker, err := updater.LoadPending()
	require.NoError(t, err)
	assert.Equal(t, h.sm.guards[1], marker.GuardUnit)
	assert.Empty(t, h.api.posts(), "success is reported by the process that confirms its health")
}

// TestSystemHandler_PinnedUpgrade_ScopesAptUpdateToAlpamonSource checks that a broken
// third-party source cannot fail a pinned upgrade's refresh, as on the legacy path.
func TestSystemHandler_PinnedUpgrade_ScopesAptUpdateToAlpamonSource(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	_, alpamonFile := writeAptAlpamonSource(t)
	h.exec.SetResult("apt-cache madison alpamon", 0, madisonOutput, nil)
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.5.0", nil)

	exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-1"})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode, output)

	assert.True(t, h.ran("apt-get", "update", "-y", "-o", "Acquire::Retries=3",
		"-o", "Dir::Etc::sourcelist="+alpamonFile,
		"-o", "Dir::Etc::sourceparts=-",
		"-o", "APT::Get::List-Cleanup=0"),
		"the update must scope to the alpamon source file, got %+v", h.exec.GetExecutedCommands())
}

// TestSystemHandler_PinnedUpgrade_AptRefreshesEveryChannelSource checks that every channel source is refreshed,
// since a pinned target may sit on another channel than the running build.
func TestSystemHandler_PinnedUpgrade_AptRefreshesEveryChannelSource(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	dir := t.TempDir()
	repos := []string{"alpamon", "alpamon-dev", "alpamon-latest"}
	for _, repo := range repos {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "alpacax_"+repo+".list"),
			[]byte("deb https://packagecloud.io/alpacax/"+repo+"/ubuntu/ jammy main\n"), 0o644))
	}
	setAptSourcesDir(t, dir)
	h.exec.SetResult("apt-cache madison alpamon", 0, " alpamon | 2.5.0-rc1 | https://packagecloud.io/alpacax/alpamon-latest/ubuntu jammy/main amd64 Packages\n", nil)
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.5.0-rc1", nil)

	exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0-rc1", AttemptID: "att-1"})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode, output)

	for _, repo := range repos {
		assert.True(t, h.ran("apt-get", "update", "-y", "-o", "Acquire::Retries=3",
			"-o", "Dir::Etc::sourcelist="+filepath.Join(dir, "alpacax_"+repo+".list"),
			"-o", "Dir::Etc::sourceparts=-",
			"-o", "APT::Get::List-Cleanup=0"),
			"the %s source must be refreshed, got %+v", repo, h.exec.GetExecutedCommands())
	}
}

func TestSystemHandler_PinnedUpgrade_ZypperRefreshesEveryChannelRepo(t *testing.T) {
	const export = "[alpamon]\nenabled=1\nbaseurl=https://packagecloud.io/alpacax/alpamon/rpm_any/rpm_any/$basearch\n\n" +
		"[alpamon-latest]\nenabled=1\nbaseurl=https://packagecloud.io/alpacax/alpamon-latest/rpm_any/rpm_any/$basearch\n"
	h := newPinnedHarness(t, utils.PkgZypper)
	h.exec.SetResult("zypper --non-interactive lr --export -", 0, export, nil)
	h.exec.SetResult("rpm -q --qf %{VERSION} alpamon", 0, "2.5.0-rc1", nil)

	exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0-rc1"})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode, output)
	assert.True(t, h.ran("zypper", "--non-interactive", "refresh", "alpamon", "alpamon-latest"),
		"the refresh must cover every channel repo, got %+v", h.exec.GetExecutedCommands())
}

func TestSystemHandler_PinnedUpgrade_MarkerAndGuardPrecedeTheInstall(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	exec := &markerCheckingExecutor{MockCommandExecutor: h.exec}
	h.handler.Executor = exec
	h.exec.SetResult("apt-cache madison alpamon", 0, madisonOutput, nil)
	// The mock answers every dpkg-query alike: the version before the install
	// is what the rollback reinstalls.
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.5.0", nil)

	exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-9", HealthGracePeriod: 3 * time.Minute})
	require.NoError(t, err)
	require.Equal(t, 0, exitCode, output)

	require.NotNil(t, exec.markerAtInstall, "the marker is on disk before the package changes")
	m := exec.markerAtInstall
	assert.Equal(t, "att-9", m.AttemptID)
	assert.Equal(t, updater.MethodPackage, m.Method)
	assert.Equal(t, utils.PkgApt, m.PackageManager)
	assert.Equal(t, "2.5.0", m.PreviousPackageVersion)
	assert.Equal(t, m.StartedAt.Add(common.UpgradeTimeout+updater.RestartDelay+3*time.Minute), m.Deadline,
		"the deadline leaves room for the install itself")
	assert.Equal(t, m.GuardUnit, h.sm.guards[0], "the guard is armed before the install")
}

func TestSystemHandler_PinnedUpgrade_FailureClearsMarkerAndGuard(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.4.0", nil)
	h.exec.SetResult("apt-cache madison alpamon", 0, "", nil)

	exitCode, _, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0"})
	require.Error(t, err)
	assert.Equal(t, 1, exitCode)

	marker, err := updater.LoadPending()
	require.NoError(t, err)
	assert.Nil(t, marker)
	require.Len(t, h.sm.guards, 1)
	assert.Equal(t, h.sm.guards, h.sm.disarmed)
	assert.Empty(t, h.sm.restarts)
}

func TestSystemHandler_PinnedUpgrade_ChangedPackageIsReinstalledOnFailure(t *testing.T) {
	const rollback = "apt-get install -y --allow-downgrades -o " + utils.AptLockTimeout + " alpamon=2.4.0"
	for _, tc := range []struct {
		name        string
		versions    []string // before, after the install, after the reinstall
		rollbackErr bool
		wantMarker  bool
	}{
		{"unchanged package needs no reinstall", []string{"2.4.0", "2.4.0"}, false, false},
		{"changed package is reinstalled", []string{"2.4.0", "2.5.0~rc1", "2.4.0"}, false, false},
		{"failed reinstall is left to the guard", []string{"2.4.0", "2.5.0~rc1"}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			h.handler.Executor = &sequencedExecutor{MockCommandExecutor: h.exec, versions: tc.versions}
			h.exec.SetResult("apt-cache madison alpamon", 0, madisonOutput, nil)
			if tc.rollbackErr {
				h.exec.SetResult(rollback, 100, "E: not found", errors.New("exit status 100"))
			}

			exitCode, _, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-11"})
			require.Error(t, err)
			assert.Equal(t, 1, exitCode)
			assert.Equal(t, updater.ClassPackageManager, h.lastReport(t).ErrorClass)

			reinstalled := h.ran("apt-get", "install", "-y", "--allow-downgrades", "-o", utils.AptLockTimeout, "alpamon=2.4.0")
			assert.Equal(t, len(tc.versions) > 2 || tc.rollbackErr, reinstalled)

			marker, err := updater.LoadPending()
			require.NoError(t, err)
			if tc.wantMarker {
				require.NotNil(t, marker)
				require.Len(t, h.sm.guards, 2, "a fresh guard is armed to retry the reinstall")
				assert.Equal(t, h.sm.guards[1], marker.GuardUnit)
				require.NotEmpty(t, h.sm.disarmed, "the first guard stood down before the reinstall")
				for _, u := range h.sm.disarmed {
					assert.Equal(t, h.sm.guards[0], u, "the fresh guard stays armed")
				}
			} else {
				assert.Nil(t, marker)
				require.Len(t, h.sm.guards, 1)
				for _, u := range h.sm.disarmed {
					assert.Equal(t, h.sm.guards[0], u)
				}
				if len(tc.versions) > 2 {
					assert.NotEmpty(t, h.sm.disarmed, "the guard stood down before the reinstall")
				}
			}
			assert.Empty(t, h.sm.restarts)
		})
	}
}

func TestSystemHandler_PinnedUpgrade_UndoAfterAFailedDowngradeOnYum(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgYum)
	seq := &rpmSequence{MockCommandExecutor: h.exec, versions: []string{"2.6.0", "2.6.0", "2.5.0", "2.6.0"}}
	h.handler.Executor = seq
	h.exec.SetResult("yum downgrade -y alpamon-2.5.0", 1, "scriptlet failed", errors.New("exit status 1"))

	exitCode, _, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0"})
	require.Error(t, err)
	assert.Equal(t, 1, exitCode)
	assert.True(t, h.ran("yum", "install", "-y", "alpamon-2.6.0"), "going back up is an install")
	marker, err := updater.LoadPending()
	require.NoError(t, err)
	assert.Nil(t, marker)
}

func TestSystemHandler_PinnedUpgrade_NeedsTheInstalledVersionToRollBack(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 1, "", errors.New("not installed"))

	exitCode, _, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-10"})
	require.Error(t, err)
	assert.Equal(t, 1, exitCode)
	assert.Equal(t, updater.ClassPackageManager, h.lastReport(t).ErrorClass)
	assert.Empty(t, h.sm.guards)
	assert.False(t, h.exec.Invoked("apt-get"))
}

func TestSystemHandler_PinnedUpgrade_PendingCheckedBeforeAlreadyAtTarget(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	require.NoError(t, updater.WritePending(&updater.PendingUpgrade{
		AttemptID: "earlier", FromVersion: "2.3.0", ToVersion: "2.4.0", Method: updater.MethodPackage,
		PackageManager: utils.PkgApt, PreviousPackageVersion: "2.3.0",
		StartedAt: time.Now(), Deadline: time.Now().Add(time.Minute),
	}))

	// The harness runs 2.4.0, the pending attempt's target.
	exitCode, _, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.4.0", AttemptID: "dup"})
	require.ErrorIs(t, err, updater.ErrUpgradePending)
	assert.Equal(t, 1, exitCode)
	assert.Equal(t, updater.OutcomeFailed, h.lastReport(t).Outcome)
}

func TestSystemHandler_PinnedUpgrade_RefusesWhileAnUpgradeIsPending(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.4.0", nil)
	require.NoError(t, updater.WritePending(&updater.PendingUpgrade{
		AttemptID: "earlier", FromVersion: "2.4.8", ToVersion: "2.4.9", Method: updater.MethodPackage,
		PackageManager: utils.PkgApt, PreviousPackageVersion: "2.4.8",
		StartedAt: time.Now(), Deadline: time.Now().Add(time.Minute),
	}))

	exitCode, _, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0"})
	require.ErrorIs(t, err, updater.ErrUpgradePending)
	assert.Equal(t, 1, exitCode)
	assert.False(t, h.exec.Invoked("apt-get"))
}

func TestSystemHandler_PinnedUpgrade_PackageScriptsRestartWithoutServiceManager(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	h.sm.restartErr = updater.ErrNoServiceManager
	h.exec.SetResult("apt-cache madison alpamon", 0, madisonOutput, nil)
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.5.0", nil)

	exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0"})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	assert.Contains(t, output, "package scripts restart")
	assert.False(t, h.ws.RestartCalled)
}

func TestSystemHandler_PinnedUpgrade_DeadlineCoversThePackageScriptRestartOnlyWithoutSystemd(t *testing.T) {
	tests := []struct {
		name      string
		systemd   bool
		allowance time.Duration
	}{
		{"without systemd", false, updater.RestartDelay + time.Minute + packageScriptRestartDelay},
		{"with systemd", true, updater.RestartDelay + time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			hasSystemd = func() bool { return tt.systemd }
			if !tt.systemd {
				h.sm.restartErr = updater.ErrNoServiceManager
			}
			h.exec.SetResult("apt-cache madison alpamon", 0, madisonOutput, nil)
			h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.5.0", nil)

			before := time.Now()
			exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0", HealthGracePeriod: time.Minute})
			after := time.Now()
			require.NoError(t, err)
			require.Equal(t, 0, exitCode, output)

			m, err := updater.LoadPending()
			require.NoError(t, err)
			require.NotNil(t, m)
			assert.False(t, m.Deadline.Before(before.Add(tt.allowance)), "deadline %v is short of the allowance", m.Deadline)
			assert.False(t, m.Deadline.After(after.Add(tt.allowance)), "deadline %v overshoots the allowance", m.Deadline)
		})
	}
}

func TestSystemHandler_PinnedUpgrade_FailedPackageRestartLeavesTheLatchToTheHandler(t *testing.T) {
	// Given the package path holding the latch, with no restart the service manager or the pool will take
	h := newPinnedHarness(t, utils.PkgApt)
	h.sm.restartErr = errors.New("systemctl failed")
	stopped := pool.NewPool(1, 1)
	require.NoError(t, stopped.Shutdown(time.Second))
	h.handler.pool = stopped
	require.True(t, updater.AcquireUpgradeLatch())
	t.Cleanup(updater.ReleaseSelfUpdateLatch)

	// When the restart into the installed package cannot be scheduled
	exitCode, _, err := h.handler.restartIntoUpgrade("v2.5.0", false)
	require.Error(t, err)
	require.Equal(t, 1, exitCode)

	// Then the latch is still held, for the handler's deferred release alone to clear
	assert.False(t, updater.AcquireUpgradeLatch())
}

func TestSystemHandler_PinnedUpgrade_AptWithoutTargetFails(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.4.0", nil)
	h.exec.SetResult("apt-cache madison alpamon", 0, "   alpamon |    2.6.0 | https://packages.example Packages\n", nil)

	exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "v2.5.0", AttemptID: "att-2"})
	require.Error(t, err)
	assert.Equal(t, 1, exitCode)
	assert.Contains(t, output, "package_manager")
	for _, c := range h.exec.GetExecutedCommands() {
		assert.False(t, c.Name == "apt-get" && len(c.Args) > 0 && c.Args[0] == "install",
			"nothing may be installed in the target's place: %v", c.Args)
	}

	r := h.lastReport(t)
	assert.Equal(t, updater.Report{
		AttemptID:   "att-2",
		FromVersion: "2.4.0",
		ToVersion:   "2.5.0",
		Outcome:     updater.OutcomeFailed,
		ErrorClass:  updater.ClassPackageManager,
		Detail:      r.Detail,
	}, r)
	assert.Contains(t, r.Detail, "do not carry alpamon 2.5.0")
}

func TestSystemHandler_PinnedUpgrade_PackageDatabaseDisagrees(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	h.exec.SetResult("apt-cache madison alpamon", 0, madisonOutput, nil)
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.6.0", nil)

	exitCode, _, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-3"})
	require.Error(t, err)
	assert.Equal(t, 1, exitCode)
	assert.Equal(t, updater.ClassPackageManager, h.lastReport(t).ErrorClass)
}

func TestSystemHandler_PinnedUpgrade_InstallFailure(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.4.0", nil)
	h.exec.SetResult("apt-cache madison alpamon", 0, madisonOutput, nil)
	h.exec.SetResult("apt-get install -y --allow-downgrades -o Acquire::Retries=3 -o "+utils.AptLockTimeout+" alpamon=2.5.0", 100, "E: broken", errors.New("exit status 100"))

	exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-4"})
	require.Error(t, err)
	assert.Equal(t, 1, exitCode)
	assert.Contains(t, output, "E: broken")
	assert.Equal(t, updater.ClassPackageManager, h.lastReport(t).ErrorClass)
}

func TestSystemHandler_PinnedUpgrade_Yum(t *testing.T) {
	for _, tc := range []struct {
		installed, verb string
	}{
		{"2.4.0", "install"},
		{"2.6.0", "downgrade"},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgYum)
			// The mock gives the same rpm answer before and after the install,
			// so only the verb is asserted; the check afterwards is covered by
			// the apt tests.
			h.exec.SetResult("rpm -q --qf %{VERSION} alpamon", 0, tc.installed, nil)

			_, _, _ = h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0"})
			assert.True(t, h.ran("yum", tc.verb, "-y", "alpamon-2.5.0"))
		})
	}
}

func TestSystemHandler_PinnedUpgrade_Zypper(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgZypper)
	h.exec.SetResult("rpm -q --qf %{VERSION} alpamon", 0, "2.5.0", nil)

	exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0"})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode, output)
	assert.True(t, h.ran("zypper", "--non-interactive", "refresh"))
	assert.True(t, h.ran("zypper", "--non-interactive", "install", "--oldpackage", "alpamon=2.5.0"))
}

func TestSystemHandler_PinnedUpgrade_SelfUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgBrew)
		var got updater.PinnedRequest
		var gotOpts updater.Options
		h.handler.pinnedUpdateFn = func(_ context.Context, req updater.PinnedRequest, opts updater.Options) error {
			got, gotOpts = req, opts
			return nil
		}
		target := &common.UpgradeTarget{
			AttemptID:         "att-8",
			HealthGracePeriod: 4 * time.Minute,
			TargetVersion:     "2.5.0",
			ArtifactURL:       "https://mirror.example/a.tar.gz",
			ArtifactDigest:    "sha256:" + strings.Repeat("a", 64),
			ChecksumsURL:      "https://mirror.example/sums",
			SignatureURL:      "https://mirror.example/sums.sig",
		}

		exitCode, output, err := h.upgrade(t, target)
		require.NoError(t, err)
		assert.Equal(t, 0, exitCode, output)
		assert.Equal(t, updater.PinnedRequest{
			TargetVersion:  "v2.5.0",
			ArtifactURL:    target.ArtifactURL,
			ArtifactDigest: target.ArtifactDigest,
			ChecksumsURL:   target.ChecksumsURL,
			SignatureURL:   target.SignatureURL,
			AttemptID:      "att-8",
			FromVersion:    "2.4.0",
			HealthGrace:    4 * time.Minute,
		}, got)
		assert.Same(t, h.sm, gotOpts.ServiceManager, "the updater arms its guard with the handler's service manager")
		assert.Zero(t, h.versions.LatestCalls)

		assert.Equal(t, []time.Duration{updater.RestartDelay}, h.sm.restarts)
		time.Sleep(2 * delayedActionDelay)
		synctest.Wait()
		assert.False(t, h.ws.RestartCalled, "restarted from outside the process")
	})
}

func TestSystemHandler_PinnedUpgrade_SelfUpdateRestartsInProcessWithoutServiceManager(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgBrew)
		h.sm.restartErr = updater.ErrNoServiceManager
		h.handler.pinnedUpdateFn = func(context.Context, updater.PinnedRequest, updater.Options) error { return nil }

		exitCode, _, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0"})
		require.NoError(t, err)
		assert.Equal(t, 0, exitCode)

		time.Sleep(2 * delayedActionDelay)
		synctest.Wait()
		assert.True(t, h.ws.RestartCalled)
	})
}

func TestSystemHandler_PinnedUpgrade_SelfUpdateFailureIsReported(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgNone)
	h.handler.pinnedUpdateFn = func(context.Context, updater.PinnedRequest, updater.Options) error {
		return updater.Classify(updater.ClassSignatureInvalid, updater.ErrNoTrustedKeys)
	}

	exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-5"})
	require.Error(t, err)
	assert.Equal(t, 1, exitCode)
	assert.Contains(t, output, "signature_invalid")
	assert.False(t, h.ws.RestartCalled)
	assert.Equal(t, updater.ClassSignatureInvalid, h.lastReport(t).ErrorClass)
}

func TestSystemHandler_PinnedUpgrade_InvalidTarget(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)

	exitCode, _, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "latest", AttemptID: "att-6"})
	require.Error(t, err)
	assert.Equal(t, 1, exitCode)
	assert.Equal(t, updater.ClassUnknown, h.lastReport(t).ErrorClass)
	assert.Empty(t, h.exec.GetExecutedCommands())
}

func TestSystemHandler_PinnedUpgrade_AlreadyAtTarget(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	original := version.Version
	version.Version = "2.5.0"
	t.Cleanup(func() { version.Version = original })

	exitCode, output, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "v2.5.0", AttemptID: "att-7"})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	assert.Contains(t, output, "Already running")
	assert.Empty(t, h.exec.GetExecutedCommands())
	r := h.lastReport(t)
	assert.Equal(t, updater.OutcomeSucceeded, r.Outcome)
	assert.Equal(t, "2.5.0", r.FromVersion)
}

func TestPickDebVersion(t *testing.T) {
	assert.Equal(t, "2.5.0", pickDebVersion(madisonOutput, "2.5.0"))
	assert.Equal(t, "1:2.5.0-1", pickDebVersion("alpamon | 1:2.5.0-1 | x\n", "2.5.0"))
	assert.Empty(t, pickDebVersion(madisonOutput, "2.5"), "a prefix of another version is not a match")
	assert.Empty(t, pickDebVersion("alpamon-pam | 2.5.0 | x\n", "2.5.0"))
	assert.Empty(t, pickDebVersion("alpamon | 2.5.0 --evil | x\n", "2.5.0"))
}

func TestPackageVersionMatches(t *testing.T) {
	assert.True(t, packageVersionMatches("2.5.0", "2.5.0"))
	assert.True(t, packageVersionMatches("2.5.0-1", "2.5.0"))
	assert.True(t, packageVersionMatches("1:2.5.0", "2.5.0"))
	assert.False(t, packageVersionMatches("2.5.01", "2.5.0"))
	assert.False(t, packageVersionMatches("", "2.5.0"))
}

func TestCompareVersions(t *testing.T) {
	assert.Equal(t, -1, updater.CompareVersions("2.5.0", "2.6.0"))
	assert.Equal(t, 1, updater.CompareVersions("2.10.0", "2.9.9"))
	assert.Equal(t, 0, updater.CompareVersions("v2.5.0", "2.5.0-1"))
}

func TestSystemHandler_PinnedUpgrade_PackageHostSaysPinsDoNotApply(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	h.exec.SetResult("apt-cache madison alpamon", 0, "", nil)

	_, _, err := h.upgrade(t, &common.UpgradeTarget{
		TargetVersion:  "2.5.0",
		AttemptID:      "att-12",
		ArtifactDigest: "sha256:" + strings.Repeat("a", 64),
	})
	require.Error(t, err)
	r := h.lastReport(t)
	assert.True(t, strings.HasPrefix(r.Detail, "digest not applicable on package-managed host; "), r.Detail)
}

func TestSystemHandler_Upgrade_LegacyPackageUpgradeWaitsForPinnedAttempt(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	require.NoError(t, updater.WritePending(&updater.PendingUpgrade{
		AttemptID: "pending", FromVersion: "2.3.0", ToVersion: "2.4.0", Method: updater.MethodPackage,
		PackageManager: utils.PkgApt, PreviousPackageVersion: "2.3.0",
		StartedAt: time.Now(), Deadline: time.Now().Add(time.Minute),
	}))

	exitCode, output, err := h.handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.ErrorIs(t, err, updater.ErrUpgradePending)
	assert.Equal(t, 1, exitCode)
	assert.Contains(t, output, "Upgrade refused")
	assert.Nil(t, findLastExecuted(h.exec, "sh"), "no package command runs")
	require.True(t, updater.AcquireUpgradeLatch(), "the latch is released afterwards")
	updater.ReleaseSelfUpdateLatch()
}

func TestSystemHandler_Upgrade_LegacyPackageUpgradeTakesTheLatch(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	require.True(t, updater.AcquireUpgradeLatch())
	t.Cleanup(updater.ReleaseSelfUpdateLatch)

	exitCode, output, err := h.handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	assert.Equal(t, "Upgrade already in progress.", output)
	assert.Empty(t, h.exec.GetExecutedCommands())
}

func TestSystemHandler_PinnedUpgrade_YumSkipsUnavailableReposOtherThanAlpamons(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgYum)
	writeYumRepos(t, map[string]string{
		"alpacax_alpamon.repo": yumAlpamonRepoFile,
		"docker-ce.repo":       yumThirdPartyRepoFile,
	})
	h.exec.SetResult("rpm -q --qf %{VERSION} alpamon", 0, "2.4.0", nil)

	_, _, _ = h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0"})

	assert.True(t, h.ran("yum",
		"--setopt=*.skip_if_unavailable=True",
		"--setopt=alpacax_alpamon.skip_if_unavailable=False",
		"--setopt=alpacax_alpamon-source.skip_if_unavailable=False",
		"install", "-y", "alpamon-2.5.0"), "the pinned install must skip every repo but alpamon's, got %+v", h.exec.GetExecutedCommands())
}

func TestSystemHandler_PinnedUpgrade_YumDisablesARepoWhoseMirrorlistFails(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgYum)
	writeYumRepos(t, map[string]string{
		"alpacax_alpamon.repo": yumAlpamonRepoFile,
		"CentOS-Base.repo":     "[base]\nmirrorlist=http://mirrorlist.centos.org/?release=$releasever&repo=os\n",
	})
	h.exec.SetResult("rpm -q --qf %{VERSION} alpamon", 0, "2.4.0", nil)
	strict := "--setopt=*.skip_if_unavailable=True --setopt=alpacax_alpamon.skip_if_unavailable=False --setopt=alpacax_alpamon-source.skip_if_unavailable=False"
	h.exec.SetResult("yum "+strict+" install -y alpamon-2.5.0", 1, "Cannot find a valid baseurl for repo: base/7/x86_64\n", nil)

	_, _, _ = h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0"})

	assert.True(t, h.ran("yum", append(strings.Fields(strict), "--disablerepo=base", "install", "-y", "alpamon-2.5.0")...),
		"the pinned install must rerun with the unreachable repo disabled, got %+v", h.exec.GetExecutedCommands())
}

func TestSystemHandler_PinnedUpgrade_YumRecordsTheReposItDisabledForTheGuard(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgYum)
	h.handler.Executor = &rpmSequence{MockCommandExecutor: h.exec, versions: []string{"2.4.0", "2.4.0", "2.5.0"}}
	writeYumRepos(t, map[string]string{
		"alpacax_alpamon.repo": yumAlpamonRepoFile,
		"CentOS-Base.repo":     "[base]\nmirrorlist=http://mirrorlist.centos.org/?release=$releasever&repo=os\n",
	})
	strict := "--setopt=*.skip_if_unavailable=True --setopt=alpacax_alpamon.skip_if_unavailable=False --setopt=alpacax_alpamon-source.skip_if_unavailable=False"
	h.exec.SetResult("yum "+strict+" install -y alpamon-2.5.0", 1, "Cannot find a valid baseurl for repo: base/7/x86_64\n", nil)

	_, _, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0"})

	require.NoError(t, err)
	marker, err := updater.LoadPending()
	require.NoError(t, err)
	require.NotNil(t, marker, "the marker stays for the health check")
	assert.Equal(t, []string{"base"}, marker.DisabledYumRepos, "the re-armed guard must reinstall without the repo the install disabled")
}

func TestSystemHandler_PinnedUpgrade_YumUndoDisablesTheReposTheInstallDisabled(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgYum)
	h.handler.Executor = &rpmSequence{MockCommandExecutor: h.exec, versions: []string{"2.4.0", "2.4.0", "2.6.0", "2.4.0"}}
	writeYumRepos(t, map[string]string{
		"alpacax_alpamon.repo": yumAlpamonRepoFile,
		"CentOS-Base.repo":     "[base]\nmirrorlist=http://mirrorlist.centos.org/?release=$releasever&repo=os\n",
	})
	strict := "--setopt=*.skip_if_unavailable=True --setopt=alpacax_alpamon.skip_if_unavailable=False --setopt=alpacax_alpamon-source.skip_if_unavailable=False"
	h.exec.SetResult("yum "+strict+" install -y alpamon-2.5.0", 1, "Cannot find a valid baseurl for repo: base/7/x86_64\n", nil)

	exitCode, _, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0"})

	require.Error(t, err)
	assert.Equal(t, 1, exitCode)
	assert.True(t, h.ran("yum", append(strings.Fields(strict), "--disablerepo=base", "downgrade", "-y", "alpamon-2.4.0")...),
		"the reinstall must skip the repo the install disabled, got %+v", h.exec.GetExecutedCommands())
	marker, err := updater.LoadPending()
	require.NoError(t, err)
	assert.Nil(t, marker, "the reinstall restored the previous version")
}

func TestSystemHandler_AnUpdateDoesNotStartAfterItsConnection(t *testing.T) {
	const ended = "the connection that delivered the command ended before it started"
	lease := &agentlease.Lease{}
	lease.Protect()
	for name, tc := range map[string]struct {
		packageManager string
		target         *common.UpgradeTarget
	}{
		"latest release":            {utils.PkgNone, nil},
		"pinned release":            {utils.PkgNone, &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-9"}},
		"pinned release, a package": {utils.PkgApt, &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-9"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newPinnedHarness(t, tc.packageManager) // its update functions fail the test
			if tc.packageManager == utils.PkgNone {
				h.handler.pinnedUpdateFn = func(context.Context, updater.PinnedRequest, updater.Options) error {
					t.Error("the update started")
					return nil
				}
			}
			grant := lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
			grant.End()
			code, output, err := h.handler.Execute(agentlease.WithGrant(t.Context(), grant), common.Upgrade.String(),
				&common.CommandArgs{Upgrade: tc.target})
			require.Error(t, err)
			assert.Equal(t, 1, code)
			assert.Contains(t, output, ended)
			assert.False(t, h.ws.RestartCalled)
			assert.Empty(t, h.exec.GetExecutedCommands())
			if tc.target != nil {
				assert.Equal(t, updater.OutcomeFailed, h.lastReport(t).Outcome)
			}
		})
	}
}

// startingExecutor checks the connection as a process is launched, like the real
// executor. The connection ends right before that.
type startingExecutor struct {
	*common.MockCommandExecutor
	grant *agentlease.Grant
}

func (e *startingExecutor) RunAsUser(ctx context.Context, username, name string, args ...string) (int, string, error) {
	e.grant.End()
	if err := agentlease.CheckStart(ctx); err != nil {
		return 1, err.Error(), err
	}
	agentlease.Started(ctx)
	return e.MockCommandExecutor.RunAsUser(ctx, username, name, args...)
}

func TestSystemHandler_PinnedUpgrade_DoesNotStartWhenItsConnectionEndsAtTheLaunch(t *testing.T) {
	lease := &agentlease.Lease{}
	lease.Protect()
	grant := lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
	h := newPinnedHarness(t, utils.PkgApt)
	h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.4.0", nil)
	h.handler.Executor = &startingExecutor{h.exec, grant}
	code, output, err := h.handler.Execute(agentlease.WithGrant(t.Context(), grant), common.Upgrade.String(),
		&common.CommandArgs{Upgrade: &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-10"}})
	require.ErrorIs(t, err, agentlease.ErrEnded)
	assert.Equal(t, 1, code)
	assert.Contains(t, output, agentlease.ErrEnded.Error())
	assert.Empty(t, h.exec.GetExecutedCommands())
	pending, err := updater.LoadPending()
	require.NoError(t, err)
	assert.Nil(t, pending)
	assert.Equal(t, updater.OutcomeFailed, h.lastReport(t).Outcome)
}
