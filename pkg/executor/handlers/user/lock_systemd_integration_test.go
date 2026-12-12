//go:build linux && integration

package user_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/executor"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	userhandler "github.com/alpacax/alpamon/v2/pkg/executor/handlers/user"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAccountLockSystemdIntegration(t *testing.T) {
	if os.Getenv("ALPAMON_SYSTEMD_INTEGRATION") != "1" {
		t.Skip("requires the isolated systemd integration runner")
	}
	require.Zero(t, os.Geteuid())
	comm, err := os.ReadFile("/proc/1/comm")
	require.NoError(t, err)
	require.Equal(t, "systemd", strings.TrimSpace(string(comm)))
	run := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
		require.NoError(t, err, "%v: %s", args, output)
		return strings.TrimSpace(string(output))
	}
	name := "alpamon-systemd-test"
	dynamicName := "alpamon-lock-dynamic"
	_, err = user.Lookup(dynamicName)
	var unknownUser user.UnknownUserError
	require.ErrorAs(t, err, &unknownUser)
	run("/usr/sbin/useradd", "-m", "-s", "/bin/sh", name)
	run("/usr/sbin/usermod", "-p", "synthetic-test-hash", name)
	home := "/home/" + name
	foo := filepath.Join(home, "timer-started")
	socketStarted := filepath.Join(home, "socket-started")
	customStarted := filepath.Join(home, "custom-started")
	socketPath := "/run/alpamon-lock-test.sock"
	units := map[string]string{
		"alpamon-lock-foo.service":            "[Service]\nType=oneshot\nUser=" + name + "\nExecStart=/usr/bin/touch " + foo + "\n[Install]\nWantedBy=multi-user.target\nAlso=alpamon-lock-root.service\n",
		"alpamon-lock-foo.timer":              "[Timer]\nOnActiveSec=100ms\nAccuracySec=1ms\nUnit=alpamon-lock-foo.service\n",
		"alpamon-lock-listener.socket":        "[Socket]\nListenStream=" + socketPath + "\nAccept=yes\n",
		"alpamon-lock-listener@.service":      "[Service]\nUser=" + name + "\nExecStart=/usr/bin/touch " + socketStarted + "\nStandardInput=socket\n",
		"alpamon-lock-custom.socket":          "[Socket]\nListenStream=/run/alpamon-lock-custom.sock\nAccept=yes\nService=alpamon-lock-custom-worker@.service\n",
		"alpamon-lock-custom-worker@.service": "[Service]\nUser=" + name + "\nExecStart=/usr/bin/touch " + customStarted + "\nStandardInput=socket\n",
		"alpamon-lock-never-loaded.service":   "[Service]\nUser=" + name + "\nExecStart=/usr/bin/touch " + home + "/never-loaded-started\n",
		"alpamon-lock-stopped.timer":          "[Timer]\nOnActiveSec=1h\nUnit=alpamon-lock-foo.service\n",
		"alpamon-lock-root.service":           "[Service]\nExecStart=/usr/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n",
		"alpamon-lock-runtime.service":        "[Service]\nUser=" + name + "\nExecStart=/usr/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n",
		"alpamon-lock-dynamic.service":        "[Service]\nDynamicUser=yes\nUser=" + dynamicName + "\nExecStart=/usr/bin/sleep infinity\n",
	}
	for unit, body := range units {
		require.NoError(t, os.WriteFile(filepath.Join("/etc/systemd/system", unit), []byte(body), 0644))
	}
	run("/usr/bin/systemctl", "daemon-reload")
	run("/usr/bin/systemctl", "enable", "alpamon-lock-foo.service")
	run("/usr/bin/systemctl", "enable", "--runtime", "alpamon-lock-runtime.service")
	// Load the idle runtime unit so discovery includes it without starting it.
	run("/usr/bin/systemctl", "show", "alpamon-lock-runtime.service")
	run("/usr/bin/systemctl", "start", "alpamon-lock-listener.socket", "alpamon-lock-custom.socket")
	enablement := func() {
		assert.Equal(t, "enabled", run("/usr/bin/systemctl", "is-enabled", "alpamon-lock-root.service"))
		assert.Equal(t, "enabled-runtime", run("/usr/bin/systemctl", "is-enabled", "alpamon-lock-runtime.service"))
	}
	runtimeLink := "/run/systemd/system/multi-user.target.wants/alpamon-lock-runtime.service"
	linkBefore, err := os.Readlink(runtimeLink)
	require.NoError(t, err)
	exists := func(path string) bool { _, err := os.Stat(path); return err == nil }
	triggerTimer := func() { run("/usr/bin/systemctl", "restart", "alpamon-lock-foo.timer") }
	connect := func() {
		conn, err := net.DialTimeout("unix", socketPath, time.Second)
		require.NoError(t, err)
		require.NoError(t, conn.Close())
	}
	triggerTimer()
	require.Eventually(t, func() bool { return exists(foo) }, 3*time.Second, 10*time.Millisecond)
	connect()
	require.Eventually(t, func() bool { return exists(socketStarted) }, 3*time.Second, 10*time.Millisecond)
	// Wait for the successful oneshot before re-triggering it under the lock.
	require.Eventually(t, func() bool {
		return run("/usr/bin/systemctl", "show", "--property=ActiveState", "--value", "alpamon-lock-foo.service") == "inactive"
	}, 3*time.Second, 10*time.Millisecond)
	require.NoError(t, os.Remove(foo))
	require.NoError(t, os.Remove(socketStarted))
	h := userhandler.NewUserHandler(executor.NewExecutor(), nil, nil)
	accountArgs := func(username string) *common.CommandArgs {
		uid, err := strconv.ParseUint(run("/usr/bin/id", "-u", username), 10, 32)
		require.NoError(t, err)
		return &common.CommandArgs{Username: username, UID: uid, LockUID: common.OptionalUint64{Value: uid, Present: true}}
	}
	change := func(command string) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		code, output, err := h.Execute(ctx, command, accountArgs(name))
		require.NoError(t, err)
		require.Zero(t, code, output)
		t.Log(output)
	}
	enablement()
	run("/usr/bin/systemctl", "stop", "alpamon-lock-foo.timer")
	run("/usr/bin/systemctl", "start", "alpamon-lock-stopped.timer")
	assert.NotContains(t, run("/usr/bin/systemctl", "list-units", "--all", "--no-legend"), "alpamon-lock-never-loaded.service")
	change("lockuser")
	assert.Equal(t, "inactive", run("/usr/bin/systemctl", "show", "--property=ActiveState", "--value", "alpamon-lock-dynamic.service"))
	for _, root := range []string{"/run/systemd/system", "/etc/systemd/system"} {
		_, err := os.Stat(filepath.Join(root, "alpamon-lock-dynamic.service.d", "zz-alpamon-user-lock.conf"))
		assert.ErrorIs(t, err, os.ErrNotExist)
	}
	run("/usr/bin/systemctl", "stop", "alpamon-lock-stopped.timer")
	run("/usr/bin/systemctl", "start", "alpamon-lock-never-loaded.service")
	assert.Equal(t, "no", run("/usr/bin/systemctl", "show", "--property=ConditionResult", "--value", "alpamon-lock-never-loaded.service"))
	_, err = os.Stat(filepath.Join(home, "never-loaded-started"))
	assert.ErrorIs(t, err, os.ErrNotExist)
	enablement()
	require.NoError(t, os.Chmod(home, 0755))
	triggerTimer()
	require.Eventually(t, func() bool {
		return run("/usr/bin/systemctl", "show", "--property=ConditionResult", "--value", "alpamon-lock-foo.service") == "no"
	}, 3*time.Second, 10*time.Millisecond)
	connect()
	customConn, err := net.DialTimeout("unix", "/run/alpamon-lock-custom.sock", time.Second)
	require.NoError(t, err)
	require.NoError(t, customConn.Close())
	assert.Never(t, func() bool { return exists(foo) || exists(socketStarted) || exists(customStarted) }, 500*time.Millisecond, 10*time.Millisecond)
	run("/usr/bin/systemctl", "stop", "alpamon-lock-foo.timer")
	change("unlockuser")
	assert.Equal(t, "inactive", run("/usr/bin/systemctl", "show", "--property=ActiveState", "--value", "alpamon-lock-stopped.timer"))
	enablement()
	linkAfter, err := os.Readlink(runtimeLink)
	require.NoError(t, err)
	assert.Equal(t, linkBefore, linkAfter)
	assert.Never(t, func() bool { return exists(foo) || exists(socketStarted) || exists(customStarted) }, 300*time.Millisecond, 10*time.Millisecond)
	assert.Equal(t, "inactive", run("/usr/bin/systemctl", "show", "--property=ActiveState", "--value", "alpamon-lock-runtime.service"))
	triggerTimer()
	require.Eventually(t, func() bool { return exists(foo) }, 3*time.Second, 10*time.Millisecond)
	t.Log("timer blocked while locked and ran after unlock; Accept=yes socket blocked; Also= root unit and enabled-runtime preserved; unlock started nothing")
	// The runner destroys this container, including all fixture users and units.
	for _, root := range []string{"/run/systemd/system", "/etc/systemd/system"} {
		for _, unit := range []string{"alpamon-lock-foo.service", "alpamon-lock-listener@.service", "alpamon-lock-custom-worker@.service", "alpamon-lock-runtime.service", "alpamon-lock-never-loaded.service"} {
			_, err := os.Stat(filepath.Join(root, unit+".d", "zz-alpamon-user-lock.conf"))
			assert.ErrorIs(t, err, os.ErrNotExist, fmt.Sprint(root, unit))
		}
	}
	changeAccount := func(command, username string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		code, output, err := h.Execute(ctx, command, accountArgs(username))
		require.NoError(t, err)
		require.Zero(t, code, output)
		return output
	}
	property := func(unit, key string) string {
		return run("/usr/bin/systemctl", "show", "--property="+key, "--value", unit)
	}
	t.Run("lingering instances", func(t *testing.T) {
		var managers []string
		for _, username := range []string{"alice", "bob"} {
			run("/usr/sbin/useradd", "-m", "-s", "/bin/sh", username)
			run("/usr/sbin/usermod", "-p", "synthetic-test-hash", username)
			run("/usr/bin/loginctl", "enable-linger", username)
			managers = append(managers, "user@"+run("/usr/bin/id", "-u", username)+".service")
		}
		run("/usr/bin/loginctl", "enable-linger", "root")
		managers = append(managers, "user@0.service")
		for _, unit := range managers {
			require.Eventually(t, func() bool { return property(unit, "ActiveState") == "active" }, 5*time.Second, 50*time.Millisecond)
		}
		changeAccount("lockuser", "alice")
		for _, root := range []string{"/run/systemd/system", "/etc/systemd/system"} {
			assert.FileExists(t, filepath.Join(root, managers[0]+".d", "zz-alpamon-user-lock.conf"))
			_, err := os.Stat(filepath.Join(root, "user@.service.d", "zz-alpamon-user-lock.conf"))
			assert.ErrorIs(t, err, os.ErrNotExist)
		}
		for _, unit := range managers[1:] {
			assert.Equal(t, "active", property(unit, "ActiveState"))
			run("/usr/bin/systemctl", "restart", unit)
			assert.Equal(t, "active", property(unit, "ActiveState"))
			assert.Equal(t, "yes", property(unit, "ConditionResult"))
		}
		changeAccount("lockuser", "bob")
		assert.Equal(t, "active", property(managers[2], "ActiveState"))
		changeAccount("unlockuser", "alice")
		changeAccount("unlockuser", "bob")
		t.Log("locking alice left bob and root user@ instances active and restartable; locking bob afterwards succeeded")
	})
	t.Run("rate-limited triggers stay stopped", func(t *testing.T) {
		socket := "alpamon-lock-recover.socket"
		path := "alpamon-lock-recover.path"
		socketFile := "/run/alpamon-lock-recover.sock"
		pathFile := "/run/alpamon-lock-recover-event"
		services := []string{"alpamon-lock-socket-worker.service", "alpamon-lock-path-worker.service"}
		fixtures := map[string]string{
			socket: "[Socket]\nListenStream=" + socketFile + "\nAccept=no\nService=" + services[0] + "\nTriggerLimitIntervalSec=10s\nTriggerLimitBurst=2\n",
			path:   "[Path]\nPathExists=" + pathFile + "\nUnit=" + services[1] + "\nTriggerLimitIntervalSec=10s\nTriggerLimitBurst=2\n",
		}
		for _, service := range services {
			fixtures[service] = "[Service]\nUser=" + name + "\nExecStart=/usr/bin/sleep infinity\n"
			// The lock condition must sort after a conventional condition reset.
			dir := filepath.Join("/etc/systemd/system", service+".d")
			require.NoError(t, os.MkdirAll(dir, 0755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "override.conf"), []byte("[Unit]\nConditionPathExists=\n"), 0644))
		}
		for unit, body := range fixtures {
			require.NoError(t, os.WriteFile(filepath.Join("/etc/systemd/system", unit), []byte(body), 0644))
		}
		run("/usr/bin/systemctl", "daemon-reload")
		run("/usr/bin/systemctl", "start", socket, path)
		changeAccount("lockuser", name)
		conn, err := net.DialTimeout("unix", socketFile, time.Second)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(pathFile, nil, 0600))
		for _, unit := range []string{socket, path} {
			require.Eventually(t, func() bool { return property(unit, "Result") == "trigger-limit-hit" }, 5*time.Second, 50*time.Millisecond)
		}
		defer func() { assert.NoError(t, conn.Close()) }()
		// Keep the path condition present and socket event pending through unlock.
		output := changeAccount("unlockuser", name)
		var result struct {
			TriggersLeftStopped []string `json:"triggers_left_stopped"`
		}
		require.NoError(t, json.Unmarshal([]byte(output), &result))
		assert.ElementsMatch(t, []string{socket, path}, result.TriggersLeftStopped)
		for _, unit := range []string{socket, path} {
			assert.NotEqual(t, "active", property(unit, "ActiveState"))
			assert.Equal(t, "trigger-limit-hit", property(unit, "Result"))
		}
		for _, service := range services {
			assert.Equal(t, "inactive", property(service, "ActiveState"))
		}
		t.Log("Accept=no socket and path stayed stopped after trigger-limit-hit; unlock reported both and started no service")
	})

	t.Run("unit naming a missing account does not block the lock", func(t *testing.T) {
		args := accountArgs(name)
		gid, err := strconv.ParseUint(run("/usr/bin/id", "-g", name), 10, 32)
		require.NoError(t, err)
		child := exec.Command("/usr/bin/sleep", "infinity")
		child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(args.UID), Gid: uint32(gid)}}
		require.NoError(t, child.Start())
		wait := make(chan error, 1)
		go func() { wait <- child.Wait() }()
		waited := false
		defer func() {
			if !waited {
				_ = child.Process.Kill()
				<-wait
			}
		}()
		path := "/etc/systemd/system/alpamon-lock-unresolved.service"
		require.NoError(t, os.WriteFile(path, []byte("[Service]\nUser=alpamon-nonexistent-user\nExecStart=/usr/bin/sleep infinity\n"), 0644))
		run("/usr/bin/systemctl", "daemon-reload")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		code, output, err := h.Execute(ctx, "lockuser", args)
		require.NoError(t, err)
		assert.Zero(t, code, output)
		assert.NotContains(t, output, "unit_unresolved")
		for _, root := range []string{"/run/systemd/system", "/etc/systemd/system"} {
			_, err := os.Stat(filepath.Join(root, "alpamon-lock-unresolved.service.d"))
			assert.ErrorIs(t, err, os.ErrNotExist)
		}
		assert.Equal(t, "L", strings.Fields(run("/usr/bin/passwd", "-S", name))[1])
		assert.Contains(t, run("/usr/bin/chage", "-l", name), "Jan 02, 1970")
		select {
		case err := <-wait:
			waited = true
			assert.Error(t, err)
		case <-ctx.Done():
			t.Fatal("account process survived the lock")
		}
		require.NoError(t, os.Remove(path))
		run("/usr/bin/systemctl", "daemon-reload")
		changeAccount("unlockuser", name)
		t.Log("unit whose User= names no account skipped; password locked, account expired, and process ended")
	})

	t.Run("unit with an undeterminable owner fails the lock", func(t *testing.T) {
		args := accountArgs(name)
		// Older systemd may read a digit-led User= as a uid, so its owner is unknown.
		path := "/etc/systemd/system/alpamon-lock-digit-led.service"
		require.NoError(t, os.WriteFile(path, []byte("[Service]\nUser=1001abc\nExecStart=/usr/bin/sleep infinity\n"), 0644))
		run("/usr/bin/systemctl", "daemon-reload")
		require.Equal(t, "1001abc", property("alpamon-lock-digit-led.service", "User"))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		code, output, err := h.Execute(ctx, "lockuser", args)
		require.NoError(t, err)
		assert.Equal(t, 1, code)
		assert.Contains(t, output, "unit_block_failed:")
		assert.Contains(t, output, "unit_unresolved: alpamon-lock-digit-led.service")
		assert.Equal(t, "L", strings.Fields(run("/usr/bin/passwd", "-S", name))[1])
		require.NoError(t, os.Remove(path))
		run("/usr/bin/systemctl", "daemon-reload")
		changeAccount("unlockuser", name)
		t.Log("digit-led User= reported unresolved; the lock failed closed with the password still locked")
	})

	t.Run("socket triggering a service that is not installed", func(t *testing.T) {
		socket := "alpamon-lock-orphan.socket"
		service := "alpamon-lock-orphan.service"
		// An ordering dependency keeps the socket loaded without starting it,
		// as a stock socket is when its service is not installed.
		anchor := "alpamon-lock-orphan-anchor.service"
		files := map[string]string{
			socket: "[Socket]\nListenStream=/run/alpamon-lock-orphan.sock\n",
			anchor: "[Unit]\nAfter=" + socket + "\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n",
		}
		for unit, body := range files {
			require.NoError(t, os.WriteFile(filepath.Join("/etc/systemd/system", unit), []byte(body), 0644))
		}
		run("/usr/bin/systemctl", "daemon-reload")
		run("/usr/bin/systemctl", "start", anchor)
		require.Contains(t, run("/usr/bin/systemctl", "list-units", "--all", "--no-legend", "--plain", socket), socket)
		require.Equal(t, "loaded", property(socket, "LoadState"))
		require.Equal(t, service, property(socket, "Triggers"))
		require.Equal(t, "not-found", property(service, "LoadState"))
		changeAccount("lockuser", name)
		for _, root := range []string{"/run/systemd/system", "/etc/systemd/system"} {
			_, err := os.Stat(filepath.Join(root, service+".d"))
			assert.ErrorIs(t, err, os.ErrNotExist)
		}
		changeAccount("unlockuser", name)
		run("/usr/bin/systemctl", "stop", anchor)
		for unit := range files {
			require.NoError(t, os.Remove(filepath.Join("/etc/systemd/system", unit)))
		}
		run("/usr/bin/systemctl", "daemon-reload")
		t.Log("loaded socket whose triggered service is not installed did not block the lock")
	})

}
