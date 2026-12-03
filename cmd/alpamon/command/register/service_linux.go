package register

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/pidfile"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"golang.org/x/sys/unix"
)

const alpamonBinPath = "/usr/bin/alpamon"

var logPath = filepath.Join(utils.LogDir(), "alpamon.log")

func ensureDirectories() error {
	if utils.HasSystemd() {
		if output, err := exec.Command("systemd-tmpfiles", "--create", "alpamon.conf").CombinedOutput(); err != nil {
			return fmt.Errorf("tmpfiles creation failed: %w\n%s", err, string(output))
		}
		// systemd-tmpfiles can exit 0 without creating the directory (e.g. on
		// systemd <235 that ignores parts of the drop-in, or when the drop-in
		// is unresolved). Without this fallback the service crash-loops on
		// 200/CHDIR because WorkingDirectory does not exist. Only "does not
		// exist" triggers the fallback; permission/IO errors and a non-dir
		// path are surfaced so packaging or filesystem faults are not masked.
		dataDir := utils.DataDir()
		info, err := os.Stat(dataDir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return utils.EnsureDirectories()
			}
			return fmt.Errorf("stat %s: %w", dataDir, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s exists but is not a directory", dataDir)
		}
		return nil
	}
	return utils.EnsureDirectories()
}

func startService() error {
	if utils.HasSystemd() {
		if output, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
			return fmt.Errorf("daemon-reload failed: %w\n%s", err, string(output))
		}

		if output, err := exec.Command("systemctl", "start", "alpamon.service").CombinedOutput(); err != nil {
			return fmt.Errorf("start failed: %w\n%s", err, string(output))
		}

		if output, err := exec.Command("systemctl", "enable", "alpamon.service").CombinedOutput(); err != nil {
			return fmt.Errorf("enable failed: %w\n%s", err, string(output))
		}

		fmt.Println("Alpamon service started and enabled.")
		return nil
	}

	return startDetachedService()
}

func startDetachedService() error {
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return fmt.Errorf("failed to open log file %s: %w", logPath, err)
	}

	cmd := backgroundAgentCommand(alpamonBinPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("failed to start alpamon process: %w", err)
	}
	_ = logFile.Close()

	pid := cmd.Process.Pid
	_ = cmd.Process.Release()

	fmt.Printf("Alpamon started (PID: %d).\n", pid)
	fmt.Printf("Logs: %s\n", logPath)
	return nil
}

func printManualStartHint() {
	if utils.HasSystemd() {
		fmt.Println("Please start the service manually:")
		fmt.Println("  sudo systemctl start alpamon")
		fmt.Println("  sudo systemctl enable alpamon")
	} else {
		fmt.Println("Please start alpamon manually:")
		fmt.Printf("  %s\n", alpamonBinPath)
	}
}

// stopService stops the alpamon systemd unit without disabling it. Used by
// register --force to bounce the unit so the fresh start reloads the new config.
// A detached process belongs to its supervisor. Preserve auth state when its
// exit cannot be confirmed, including a stale PID now used by another process.
func stopService() (func() error, error) {
	if err := cancelDeferredRestart(); err != nil {
		return nil, err
	}
	var restart func() error
	if utils.HasSystemd() {
		for _, unit := range []string{"alpamon-restart.timer", "alpamon-restart.service"} {
			if err := stopSystemdUnit(unit); err != nil {
				return nil, err
			}
		}
		running, err := systemdAgentRunning()
		if err != nil {
			return nil, err
		}
		if err := stopSystemdUnit("alpamon.service"); err != nil {
			return nil, err
		}
		if running {
			// Restore only the running state; registration must not enable a previously disabled unit on rollback.
			restart = func() error { return exec.Command("systemctl", "start", "alpamon.service").Run() }
		}
	}
	data, err := os.ReadFile(pidfile.FilePath("alpamon"))
	if errors.Is(err, os.ErrNotExist) {
		return restart, nil
	}
	if err != nil {
		return restart, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return restart, errors.New("cannot verify agent PID file")
	}
	if err = syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return restart, nil
	}
	if err := stopDetachedAgent(pid); err != nil {
		return restart, fmt.Errorf("stop the agent with its supervisor and retry: %w", err)
	}
	if restart == nil {
		restart = startDetachedService
	}
	return restart, nil
}

func systemdAgentRunning() (bool, error) {
	const unit = "alpamon.service"
	out, err := exec.Command("systemctl", "show", "-p", "MainPID", unit).Output()
	value, ok := strings.CutPrefix(strings.TrimSpace(string(out)), "MainPID=")
	if err == nil && ok {
		pid, parseErr := strconv.ParseUint(value, 10, 32)
		if parseErr == nil {
			return pid != 0, nil
		}
	}
	if systemdUnitMissing(unit) {
		return false, nil
	}
	return false, errors.New("cannot verify alpamon.service MainPID")
}

func systemdUnitMissing(unit string) bool {
	state, err := exec.Command("systemctl", "show", "-p", "LoadState", unit).Output()
	return err == nil && strings.TrimSpace(string(state)) == "LoadState=not-found"
}

func stopSystemdUnit(unit string) error {
	if output, err := exec.Command("systemctl", "stop", unit).CombinedOutput(); err != nil {
		if !systemdUnitMissing(unit) {
			return fmt.Errorf("stop %s: %w: %s", unit, err, output)
		}
	}
	return nil
}

// Use postinstall's lock so a worker that already checked its token finishes
// before the service is stopped. A later worker will find its token missing.
func cancelDeferredRestart() error {
	dir, err := unix.Open("/run/alpamon", unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dir) }()
	var st unix.Stat_t
	if err = unix.Fstat(dir, &st); err != nil {
		return err
	}
	if st.Uid != 0 || st.Mode&0022 != 0 {
		return errors.New("unsafe agent runtime directory")
	}
	fd, err := unix.Openat(dir, "restart.lock", unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err = unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 {
		return errors.New("unsafe agent restart lock")
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("restart is in progress; retry when it finishes: %w", err)
	}
	if err = unix.Unlinkat(dir, "restart.token", 0); errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

// The peer handle pins the listener process before its identity is checked.
func stopDetachedAgent(pid int) error {
	peerConn, err := net.DialTimeout("unix", filepath.Join(utils.RunDir(), "auth.sock"), time.Second)
	if err != nil {
		return err
	}
	conn := peerConn.(*net.UnixConn)
	file, err := conn.File()
	_ = conn.Close()
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	fd := int(file.Fd())
	handle, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(handle) }()
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return err
	}
	if peer.Uid != 0 || int(peer.Pid) != pid {
		return errors.New("agent listener identity changed")
	}
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return err
	}
	target, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return err
	}
	if !os.SameFile(self, target) {
		return errors.New("agent executable differs")
	}
	if err = unix.PidfdSendSignal(handle, unix.SIGTERM, nil, 0); err != nil {
		return err
	}
	_ = file.Close() // Let the agent drain this connection.
	fds := []unix.PollFd{{Fd: int32(handle), Events: unix.POLLIN}}
	deadline := time.Now().Add(time.Minute)
	for remaining := time.Until(deadline); remaining > 0; remaining = time.Until(deadline) {
		_, err = unix.Poll(fds, int(remaining.Milliseconds())+1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if fds[0].Revents&unix.POLLIN != 0 {
			return nil
		}
	}
	return errors.New("agent exit was not confirmed")
}

// removeService stops and disables the alpamon systemd unit (full teardown for
// unregister). Best-effort/idempotent: errors from `systemctl stop`/`disable` on
// an already-stopped or non-existent unit are intentionally ignored so
// unregister never fails on an already-clean box. On hosts without systemd there
// is no durable service to remove (the agent runs as a detached background
// process that exits on host teardown).
func removeService() error {
	if utils.HasSystemd() {
		_, _ = exec.Command("systemctl", "stop", "alpamon.service").CombinedOutput()
		_, _ = exec.Command("systemctl", "disable", "alpamon.service").CombinedOutput()
	}
	return nil
}

func backgroundAgentCommand(executable string) *exec.Cmd {
	cmd := exec.Command(executable)
	cmd.Env = utils.WithoutPluginEnvironment()
	return cmd
}
