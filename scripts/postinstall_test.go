//go:build linux

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Tests that run a package manager stub stay serial: find_running_upgrade scans all of /proc, so a parallel
// test's deferred job would wait for that stub too. The others run in parallel, each in its own temp dir.

// driverScript runs postinstall's upgrade path with every host-touching step stubbed out. The
// restart stub records whether the agent had already seen the upgrade command exit.
const driverScript = `
umask 022
POSTINSTALL_SOURCED=1
source "$POSTINSTALL"
check_root_permission() { :; }
if [ -n "${PIDS_REUSED-}" ]; then # every waited-for PID looks alive, as if reused after its process exited
  kill() { if [ "$1" = -0 ] && [ -n "$2" ]; then return 0; fi; command kill "$@"; }
fi
check_systemd_status() { SYSTEMD_AVAILABLE=false; }
check_alpamon_binary() { :; }
cleanup_old_binary() { :; }
create_directories() { :; }
restart_alpamon_process() {
  if [ -n "${EVENTS-}" ]; then echo "start $DIR" >> "$EVENTS"; fi
  sleep "${RESTART_TIME:-0}"
  if [ -e "$DIR/${DONE_MARKER:-exited}" ]; then echo after; else echo before; fi > "$DIR/restarted.tmp"
  mv "$DIR/restarted.tmp" "$DIR/restarted"
  if [ -n "${EVENTS-}" ]; then echo "end $DIR" >> "$EVENTS"; fi
}
ALPAMON_LOG="$DIR/alpamon.log"
RESTART_GRACE="${GRACE:-1}" # the agent touches "exited" only after reaping the command and draining its output
RESTART_WAIT_LIMIT="$WAIT_LIMIT"
RESTART_TOKEN_FILE="${TOKEN_FILE:-$DIR/restart.token}"
RESTART_LOCK_FILE="${LOCK_FILE:-$DIR/upgrade.lock}"
RESTART_LOCK_WAIT="${LOCK_WAIT:-1800}"
RESTART_SERIAL_FILE="${SERIAL_FILE:-$DIR/restart.lock}"
set -e
main 2
`

// agentScript runs a command as pkg/executor does: own process group, output drained to EOF, group
// SIGKILLed after. The command plays a package manager that outlives its scriptlet by $HOLD seconds. With
// WEBSH_PM_HOLD set, a Websh shell started before set -m, so it stays in the agent's group, runs one too.
const agentScript = `
if [ -n "${WEBSH_PM_HOLD-}" ]; then
  bash -c '"$DIR/apt-get" "$WEBSH_PM_HOLD"; touch "$DIR/websh-pm-exited"; sleep 60' &
fi
set -m
mkfifo "$DIR/out"
cat "$DIR/out" > "$DIR/output.txt" &
reader=$!
bash -c 'bash ${DRIVER_FLAGS-} "$DIR/driver.sh"; sleep "$HOLD"' > "$DIR/out" 2>&1 &
command=$!
echo "$command" > "$DIR/command.pid"
wait "$command"
wait "$reader"
touch "$DIR/exited"
kill -KILL -- "-$command" 2>/dev/null || true
if [ -n "${SECOND_HOLD-}" ]; then
  "$DIR/apt-get" "$SECOND_HOLD"
  touch "$DIR/second-exited"
fi
wait
`

type upgradeRun struct {
	dir string
	env []string
}

func newUpgradeRun(t *testing.T, waitLimit, hold int) *upgradeRun {
	t.Helper()
	postinstall, err := filepath.Abs("postinstall.sh")
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "driver.sh"), []byte(driverScript), 0o600))
	return &upgradeRun{
		dir: dir,
		env: append(os.Environ(),
			"POSTINSTALL="+postinstall,
			"DIR="+dir,
			"WAIT_LIMIT="+strconv.Itoa(waitLimit),
			"HOLD="+strconv.Itoa(hold),
		),
	}
}

// startAgent runs the upgrade as a child of a process whose comm is "alpamon", the name
// postinstall's pkill matches. Wait returns once the agent has reaped and killed the command.
func (r *upgradeRun) startAgent(t *testing.T) *exec.Cmd {
	t.Helper()
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)
	agent := filepath.Join(r.dir, "alpamon")
	require.NoError(t, os.Symlink(bash, agent))

	cmd := exec.Command(agent, "-c", agentScript)
	cmd.Env = r.env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		if data, err := os.ReadFile(filepath.Join(r.dir, "command.pid")); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
				_ = syscall.Kill(-pid, syscall.SIGKILL)
			}
		}
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})
	return cmd
}

func (r *upgradeRun) log(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(r.dir, "alpamon.log"))
	require.NoError(t, err)
	return string(data)
}

// restarted waits up to timeout for the restart stub and returns what it recorded.
func (r *upgradeRun) restarted(t *testing.T, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		data, err := os.ReadFile(filepath.Join(r.dir, "restarted"))
		if err == nil {
			return strings.TrimSpace(string(data))
		}
		require.ErrorIs(t, err, os.ErrNotExist)
		if time.Now().After(deadline) {
			return ""
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestSelfUpgradeWithoutSystemdRestartsOnlyAfterTheUpgradeCommandExits(t *testing.T) {
	t.Parallel()
	// Given an agent-run upgrade whose package manager outlives the scriptlet by two seconds
	run := newUpgradeRun(t, 60, 2)

	// When the agent runs it, reaps it, and SIGKILLs its process group
	require.NoError(t, run.startAgent(t).Wait())

	// Then the restart still happens, and only after the agent saw the command exit
	assert.Equal(t, "after", run.restarted(t, 15*time.Second),
		"the restart must wait for the upgrade command to exit and survive the agent's group kill")
}

func TestSelfUpgradeWithoutSystemdCreatesAMissingLogOwnerAndGroupReadableOnly(t *testing.T) {
	t.Parallel()
	// Given an agent-run upgrade on a host whose log file is gone, under umask 022
	run := newUpgradeRun(t, 60, 0)
	logPath := filepath.Join(run.dir, "alpamon.log")
	_, err := os.Stat(logPath)
	require.ErrorIs(t, err, os.ErrNotExist)

	// When the deferred restart has run
	require.NoError(t, run.startAgent(t).Wait())
	require.NotEmpty(t, run.restarted(t, 15*time.Second))

	// Then the log it wrote to has the 0640 mode cmd/alpamon/command/register/service_linux.go gives it
	info, err := os.Stat(logPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
}

func TestSelfUpgradeWithoutSystemdRestartsOnceTheWaitLimitPasses(t *testing.T) {
	t.Parallel()
	// Given an agent-run upgrade whose command stays up well past a one-second wait limit
	run := newUpgradeRun(t, 1, 8)

	// When the agent runs it
	run.startAgent(t)

	// Then the restart happens while the command is still running instead of waiting forever
	assert.Equal(t, "before", run.restarted(t, 6*time.Second))
}

func TestUpgradeWithoutSystemdOutsideTheAgentRestartsBeforeReturning(t *testing.T) {
	t.Parallel()
	// Given an upgrade an operator runs by hand, with no alpamon process among its ancestors
	run := newUpgradeRun(t, 60, 0)
	cmd := exec.Command("bash", filepath.Join(run.dir, "driver.sh"))
	cmd.Env = run.env

	// When postinstall runs
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))

	// Then the restart has already run by the time postinstall returns
	assert.FileExists(t, filepath.Join(run.dir, "restarted"))
}

func TestSelfUpgradeWithoutSystemdLeavesTheRestartToALaterUpgrade(t *testing.T) {
	t.Parallel()
	// Given a deferred restart still in its grace when a second self-upgrade starts, both sharing one token file
	tokenFile := filepath.Join(t.TempDir(), "restart.token")
	first := newUpgradeRun(t, 60, 0)
	first.env = append(first.env, "GRACE=4", "TOKEN_FILE="+tokenFile)
	second := newUpgradeRun(t, 60, 0)
	second.env = append(second.env, "TOKEN_FILE="+tokenFile)
	require.NoError(t, first.startAgent(t).Wait())

	// When the second upgrade runs before the first job's grace ends
	require.NoError(t, second.startAgent(t).Wait())

	// Then only the later job restarts the agent
	assert.Equal(t, "after", second.restarted(t, 15*time.Second))
	assert.Empty(t, first.restarted(t, 6*time.Second), "the superseded job must not restart the agent again")
}

func TestSelfUpgradeWithoutSystemdLeavesTheRestartToAManualUpgradeDuringItsGrace(t *testing.T) {
	t.Parallel()
	// Given a deferred restart still in its grace, sharing its token file with an operator's upgrade
	tokenFile := filepath.Join(t.TempDir(), "restart.token")
	deferred := newUpgradeRun(t, 60, 0)
	deferred.env = append(deferred.env, "GRACE=3", "TOKEN_FILE="+tokenFile)
	manual := newUpgradeRun(t, 60, 0)
	manual.env = append(manual.env, "TOKEN_FILE="+tokenFile)
	require.NoError(t, deferred.startAgent(t).Wait())

	// When the operator upgrades by hand outside the agent
	cmd := exec.Command("bash", filepath.Join(manual.dir, "driver.sh"))
	cmd.Env = manual.env
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))

	// Then the manual upgrade restarts the agent and the deferred job does not restart it again
	assert.FileExists(t, filepath.Join(manual.dir, "restarted"))
	assert.Empty(t, deferred.restarted(t, 6*time.Second))
	assert.Contains(t, deferred.log(t), "A later upgrade took over the deferred restart")
}

func TestUpgradeWithoutSystemdOutsideTheAgentWaitsForADeferredRestartAlreadyUnderWay(t *testing.T) {
	t.Parallel()
	// Given a deferred job that has passed its token check and is three seconds into restarting the agent
	shared := t.TempDir()
	events := filepath.Join(shared, "events")
	common := []string{"TOKEN_FILE=" + filepath.Join(shared, "restart.token"), "SERIAL_FILE=" + filepath.Join(shared, "restart.lock"), "EVENTS=" + events}
	deferred := newUpgradeRun(t, 60, 0)
	deferred.env = append(deferred.env, append(common, "RESTART_TIME=3")...)
	manual := newUpgradeRun(t, 60, 0)
	manual.env = append(manual.env, common...)
	require.NoError(t, deferred.startAgent(t).Wait())
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(events)
		return err == nil && strings.Contains(string(data), "start "+deferred.dir)
	}, 15*time.Second, 50*time.Millisecond)

	// When the operator upgrades by hand outside the agent
	cmd := exec.Command("bash", filepath.Join(manual.dir, "driver.sh"))
	cmd.Env = manual.env
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))

	// Then the manual restart starts only after the deferred one has finished
	data, err := os.ReadFile(events)
	require.NoError(t, err)
	assert.Equal(t, []string{"start " + deferred.dir, "end " + deferred.dir, "start " + manual.dir, "end " + manual.dir},
		strings.Split(strings.TrimSpace(string(data)), "\n"))
}

func TestSelfUpgradeWithoutSystemdStillRestartsInPOSIXModeWhenTheLockCannotBeOpened(t *testing.T) {
	t.Parallel()
	// Given an agent-run upgrade under sh, as rpm runs scriptlets, whose lock directory is missing
	run := newUpgradeRun(t, 60, 0)
	run.env = append(run.env, "DRIVER_FLAGS=--posix", "LOCK_FILE="+filepath.Join(run.dir, "missing", "upgrade.lock"))

	// When the agent runs it
	require.NoError(t, run.startAgent(t).Wait())

	// Then the job survives the failed open and still restarts the agent
	assert.Equal(t, "after", run.restarted(t, 15*time.Second))
}

func TestSelfUpgradeWithoutSystemdWaitsForAnUpgradeTheAgentStartsDuringTheGrace(t *testing.T) {
	// Given an agent older than the upgrade lock that starts a second upgrade during the grace
	run := newUpgradeRun(t, 60, 0)
	require.NoError(t, os.WriteFile(filepath.Join(run.dir, "apt-get"), []byte("#!/bin/bash\nsleep \"$1\"\n"), 0o700))
	run.env = append(run.env, "GRACE=2", "SECOND_HOLD=4", "DONE_MARKER=second-exited")

	// When the first upgrade command exits and the agent runs the second one
	require.NoError(t, run.startAgent(t).Wait())

	// Then the job restarts the agent only after the second command has exited
	assert.Equal(t, "after", run.restarted(t, 15*time.Second))
	assert.Contains(t, run.log(t), "is running; waiting for it before restarting")
}

// startWebshUpgrade runs an upgrade while a Websh shell of the same agent has a package manager running for pmHold
// seconds and then stays open.
func startWebshUpgrade(t *testing.T, pmHold int) *upgradeRun {
	t.Helper()
	run := newUpgradeRun(t, 60, 0)
	require.NoError(t, os.WriteFile(filepath.Join(run.dir, "apt-get"), []byte("#!/bin/bash\nsleep \"$1\"\n"), 0o700))
	run.env = append(run.env, "GRACE=2", "WEBSH_PM_HOLD="+strconv.Itoa(pmHold), "DONE_MARKER=websh-pm-exited")
	run.startAgent(t)
	return run
}

func TestSelfUpgradeWithoutSystemdReleasesTheUpgradeLockWhileWaitingForAWebshPackageManager(t *testing.T) {
	// Given a deferred restart that found a package manager running in a Websh shell
	run := startWebshUpgrade(t, 8)
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(filepath.Join(run.dir, "alpamon.log"))
		return err == nil && strings.Contains(string(data), "is running; waiting for it before restarting")
	}, 10*time.Second, 50*time.Millisecond)

	// When the console starts an upgrade while the job waits
	f, err := os.OpenFile(filepath.Join(run.dir, "upgrade.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)

	// Then the agent can take the upgrade lock
	require.NoError(t, err, "the job must not hold the upgrade lock while it waits")
	require.NoError(t, syscall.Flock(int(f.Fd()), syscall.LOCK_UN))
}

func TestSelfUpgradeWithoutSystemdRestartsAGraceAfterAWebshPackageManagerExitsWhileItsShellStaysOpen(t *testing.T) {
	// Given a deferred restart that found a package manager in a Websh shell that stays open after it exits
	// When the package manager exits four seconds in
	run := startWebshUpgrade(t, 4)

	// Then the job restarts the agent a grace later instead of waiting for the shell
	assert.Equal(t, "after", run.restarted(t, 12*time.Second))
}

// holdLock takes the upgrade lock the way the agent's latch does and returns its release.
func holdLock(t *testing.T, path string) func() {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	require.NoError(t, err)
	require.NoError(t, syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	return func() { _ = f.Close() }
}

func TestSelfUpgradeWithoutSystemdWaitsForTheUpgradeLockAndStandsDownForANewerToken(t *testing.T) {
	t.Parallel()
	// Given a deferred restart whose grace ends while another upgrade holds the lock
	run := newUpgradeRun(t, 60, 0)
	lockFile := filepath.Join(run.dir, "upgrade.lock")
	tokenFile := filepath.Join(run.dir, "restart.token")
	run.env = append(run.env, "GRACE=2")
	release := holdLock(t, lockFile)
	defer release()
	require.NoError(t, run.startAgent(t).Wait())

	// When the grace passes
	// Then the job does not restart the agent mid-upgrade
	require.Empty(t, run.restarted(t, 5*time.Second))

	// And once the holder's own deferred restart replaced the token and released the lock, the job stands down
	require.NoError(t, os.WriteFile(tokenFile, []byte("newer\n"), 0o600))
	release()
	assert.Empty(t, run.restarted(t, 4*time.Second))
	assert.Contains(t, run.log(t), "A later upgrade took over the deferred restart")
}

func TestSelfUpgradeWithoutSystemdRestartsAGraceAfterTheUpgradeLockIsReleasedWithTheSameToken(t *testing.T) {
	t.Parallel()
	// Given a deferred restart whose grace ends while the agent still holds the lock for an upgrade
	run := newUpgradeRun(t, 60, 0)
	run.env = append(run.env, "GRACE=3")
	release := holdLock(t, filepath.Join(run.dir, "upgrade.lock"))
	defer release()
	require.NoError(t, run.startAgent(t).Wait())
	require.Empty(t, run.restarted(t, 5*time.Second))

	// When the holder releases without a newer token
	release()

	// Then the job gives that upgrade's result a full grace before it restarts the agent
	require.Empty(t, run.restarted(t, 2*time.Second))
	assert.Equal(t, "after", run.restarted(t, 10*time.Second))
	assert.Contains(t, run.log(t), "waiting out the grace again")
}

func TestSelfUpgradeWithoutSystemdDoesNotWaitAgainOnTheExitedCommandAfterTheUpgradeLockIsReleased(t *testing.T) {
	t.Parallel()
	// Given a deferred restart whose command PID was reused, and whose grace ends while the agent holds the lock
	run := newUpgradeRun(t, 3, 0)
	run.env = append(run.env, "GRACE=1", "PIDS_REUSED=1")
	release := holdLock(t, filepath.Join(run.dir, "upgrade.lock"))
	defer release()
	require.NoError(t, run.startAgent(t).Wait())
	require.Empty(t, run.restarted(t, 5*time.Second))

	// When the holder releases the lock
	release()

	// Then the job restarts a grace later instead of waiting on the old command's PID again
	assert.Equal(t, "after", run.restarted(t, 2500*time.Millisecond))
}

func TestSelfUpgradeWithoutSystemdRestartsAGraceAfterTheUpgradeLockIsReleasedPastTheDeadline(t *testing.T) {
	t.Parallel()
	// Given a deferred restart with a six-second deadline whose grace ends while the agent holds the lock
	run := newUpgradeRun(t, 60, 0)
	run.env = append(run.env, "GRACE=3", "LOCK_WAIT=6")
	release := holdLock(t, filepath.Join(run.dir, "upgrade.lock"))
	defer release()
	require.NoError(t, run.startAgent(t).Wait())
	require.Empty(t, run.restarted(t, 7*time.Second))

	// When the holder releases only after the deadline has passed
	release()

	// Then the job still gives that upgrade's result a full grace before it restarts the agent
	require.Empty(t, run.restarted(t, 2*time.Second))
	assert.Equal(t, "after", run.restarted(t, 10*time.Second))
	assert.Contains(t, run.log(t), "waiting out the grace once more")
}

func TestStartAlpamonProcessDoesNotPassLocksOrPluginEnvironment(t *testing.T) {
	for _, shell := range []string{"bash", "sh"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			// Given an agent binary that reports which of fds 8 and 9 are open, and both open in the caller
			dir := t.TempDir()
			postinstall, err := filepath.Abs("postinstall.sh")
			require.NoError(t, err)
			fakeAgent := filepath.Join(dir, "agent.sh")
			require.NoError(t, os.WriteFile(fakeAgent, []byte(
				"#!/bin/bash\nls /proc/self/fd > \""+dir+"/fds\"\nprintf '%s\\n' \"${!PLUGIN_@}\" > \""+dir+"/plugin-vars\"\nsleep 2\n"), 0o700))
			driver := `
POSTINSTALL_SOURCED=1
. "$POSTINSTALL"
create_log_file() { :; }
ALPAMON_BIN="$FAKE_AGENT"
ALPAMON_LOG="$DIR/alpamon.log"
export PLUGIN_ID=synthetic PLUGIN_KEY=synthetic PLUGIN_EXTRA=synthetic
exec 8>>"$DIR/restart.lock" 9>>"$DIR/upgrade.lock"
start_alpamon_process
`
			cmd := exec.Command(shell, "-c", driver)
			cmd.Env = append(os.Environ(), "POSTINSTALL="+postinstall, "FAKE_AGENT="+fakeAgent, "DIR="+dir)

			// When postinstall starts the new agent
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, string(out))

			// Then the agent holds neither lock fd
			data, err := os.ReadFile(filepath.Join(dir, "fds"))
			require.NoError(t, err)
			assert.NotContains(t, strings.Fields(string(data)), "8")
			assert.NotContains(t, strings.Fields(string(data)), "9")
			data, err = os.ReadFile(filepath.Join(dir, "plugin-vars"))
			require.NoError(t, err)
			assert.Empty(t, strings.TrimSpace(string(data)))
		})
	}
}

func TestNeedrestartDefersOnlyAlpamonDuringWebshUpgrade(t *testing.T) {
	const service = "0::/system.slice/alpamon.service"
	const websh = service + "/alpamon-command-example"
	config, err := os.ReadFile("../configs/needrestart.conf")
	require.NoError(t, err)
	rule := strings.NewReplacer("/proc/self/cgroup", "cgroup", "/usr/bin/systemctl", "./systemctl").Replace(string(config))
	const check = `
for my $unit ("alpamon.service", "other.service") {
    my $restart = 1;
    for my $pattern (keys %{$nrconf{override_rc}}) {
        $restart = $nrconf{override_rc}{$pattern} if $unit =~ /$pattern/;
    }
    print "$unit=$restart\n";
}`
	for _, tc := range []struct {
		name, group, mode, timer, input string
		siteRule, deferAgent            bool
	}{
		{"Websh", websh, "u", "waiting", "terminal", false, true},
		{"redirected stdin", websh, "u", "waiting", "redirected", false, false},
		{"PTY stdin without a controlling terminal", websh, "u", "waiting", "inherited", false, false},
		{"site requires restart", websh, "u", "waiting", "terminal", true, false},
		{"external apt", "0::/user.slice/session.scope", "u", "waiting", "terminal", false, false},
		{"agent command", websh, "u", "waiting", "detached", false, false},
		{"timer failed", websh, "u", "failed", "terminal", false, false},
		{"timer elapsed", websh, "u", "elapsed", "terminal", false, false},
		{"manual scan", websh, "", "waiting", "terminal", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup"), []byte(tc.group+"\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\necho "+tc.timer+"\n"), 0o700))
			setup := "use strict; our %nrconf; our $opt_m = shift;\n"
			if tc.siteRule {
				setup += `$nrconf{override_rc}{qr(^alpamon\.service$)} = 1;`
			}
			cmd := exec.CommandContext(t.Context(), "perl", "-e", setup+rule+check, tc.mode)
			cmd.Dir = dir
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if tc.input != "detached" {
				master, tty, err := pty.Open()
				require.NoError(t, err)
				defer func() { _ = master.Close() }()
				defer func() { _ = tty.Close() }()
				if tc.input == "terminal" || tc.input == "redirected" {
					cmd.ExtraFiles = []*os.File{tty}
					cmd.SysProcAttr.Setctty = true
					cmd.SysProcAttr.Ctty = 3
				}
				if tc.input == "terminal" || tc.input == "inherited" {
					cmd.Stdin = tty
				}
			}
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", out)
			want := "alpamon.service=1\nother.service=1\n"
			if tc.deferAgent {
				want = "alpamon.service=0\nother.service=1\n"
			}
			assert.Equal(t, want, string(out))
		})
	}
}
