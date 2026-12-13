//go:build !windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fileDispatch struct {
	pathContents []byte
	calls        int
}

func (*fileDispatch) HasHandler(string) bool { return true }

func (d *fileDispatch) Execute(_ context.Context, _ string, args *common.CommandArgs) (int, string, error) {
	d.calls++
	content, err := io.ReadAll(args.VerifiedFile)
	d.pathContents = content
	return 0, "", err
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "file-entrypoint", "tunnel-daemon":
			main()
			return
		}
	}
	os.Exit(m.Run())
}

func TestFileCommandUsesNamedAccountWhenRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root agent and a non-root target")
	}
	target, _ := workerTestAccount(t)
	const fixture = "named-account"
	if len(os.Args) != 6 || os.Args[4] != fixture {
		dir, executable := workerCLI(t)
		cmd := exec.CommandContext(t.Context(), executable, "-test.v", "-test.run=^"+t.Name()+"$", "--", fixture, dir)
		cmd.Env = []string{}
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		assert.Contains(t, string(output), "--- PASS: "+t.Name())
		return
	}

	group, err := user.LookupGroupId(target.Gid)
	require.NoError(t, err)
	content := []byte("printf 'fixture\\n'\n")
	path := filepath.Join(os.Args[5], "script")
	require.NoError(t, os.WriteFile(path, content, 0600))
	payload, err := json.Marshal(protocol.FileExecPayload{
		Path: path, Interpreter: "/bin/sh", SHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(content)),
	})
	require.NoError(t, err)
	command := protocol.Command{Shell: "file", User: target.Username, Group: group.Name, Data: string(payload)}

	dispatch := &fileDispatch{}
	cr := runner.NewCommandRunner(nil, nil, command, protocol.CommandData{}, dispatch)
	require.NoError(t, cr.Run(t.Context()))
	assert.Zero(t, dispatch.calls)

	require.NoError(t, os.Chmod(path, 0644))
	require.NoError(t, cr.Run(t.Context()))
	require.Equal(t, 1, dispatch.calls)
	assert.Equal(t, content, dispatch.pathContents)
}

func TestWorkerCommandLinesWhenRootOrNonRoot(t *testing.T) {
	dir, executable := workerCLI(t)
	var credential *syscall.Credential
	if os.Geteuid() == 0 {
		_, credential = workerTestAccount(t)
	}

	path := filepath.Join(dir, "entrypoint")
	content := []byte("printf 'fixture\\n'\n")
	require.NoError(t, os.WriteFile(path, content, 0644))
	fileCmd := exec.CommandContext(t.Context(), executable, "file-entrypoint", "--", path)
	fileCmd.SysProcAttr = &syscall.SysProcAttr{Credential: credential}
	fileCmd.Env = []string{}
	output, err := fileCmd.CombinedOutput()
	require.NoError(t, err, "%s", output)
	assert.Equal(t, content, output)

	fileCmd = exec.CommandContext(t.Context(), executable, "file-entrypoint", "--", filepath.Join(dir, "missing"))
	fileCmd.SysProcAttr = &syscall.SysProcAttr{Credential: credential}
	fileCmd.Env = []string{}
	output, err = fileCmd.Output()
	var exitStatus *exec.ExitError
	require.ErrorAs(t, err, &exitStatus)
	assert.Equal(t, 1, exitStatus.ExitCode())
	assert.Empty(t, output)
	assert.Equal(t, "no such file or directory\n", string(exitStatus.Stderr))

	parent := filepath.Join(dir, "run")
	socketDir := filepath.Join(parent, "tunnels")
	require.NoError(t, os.Mkdir(parent, 0700))
	require.NoError(t, os.Mkdir(socketDir, 0700))
	if credential != nil {
		require.NoError(t, os.Chown(socketDir, int(credential.Uid), int(credential.Gid)))
	}
	socketDirFile, err := os.Open(socketDir)
	require.NoError(t, err)
	defer func() { _ = socketDirFile.Close() }()

	const socketName = "relay.sock"
	tunnelExecutable := executable
	if runtime.GOOS == "linux" {
		tunnelExecutable, err = utils.SelfExecPath()
		require.NoError(t, err)
	}
	tunnelCmd := exec.CommandContext(t.Context(), tunnelExecutable, "tunnel-daemon", "--socket-dir-fd", "--", socketName)
	tunnelCmd.SysProcAttr = &syscall.SysProcAttr{Credential: credential}
	tunnelCmd.ExtraFiles = []*os.File{socketDirFile}
	tunnelCmd.Env = []string{}
	tunnelCmd.Stderr = os.Stderr
	require.NoError(t, tunnelCmd.Start())
	t.Cleanup(func() {
		_ = tunnelCmd.Process.Kill()
		_ = tunnelCmd.Wait()
	})
	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("unix", filepath.Join(socketDir, socketName), 100*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 5*time.Second, 50*time.Millisecond)
	if runtime.GOOS == "linux" {
		comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", tunnelCmd.Process.Pid))
		require.NoError(t, err)
		assert.Equal(t, "alpamon\n", string(comm))
	}
}

func workerCLI(t *testing.T) (string, string) {
	t.Helper()
	// Keep the socket path within macOS's sockaddr_un limit.
	dir, err := os.MkdirTemp("/tmp", "alpc")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	executable, err := os.Executable()
	require.NoError(t, err)
	if os.Geteuid() != 0 {
		return dir, executable
	}
	require.NoError(t, os.Chmod(dir, 0755))
	source, err := os.Open(executable)
	require.NoError(t, err)
	defer func() { _ = source.Close() }()
	path := filepath.Join(dir, "alpamon-test")
	dst, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	require.NoError(t, err)
	_, err = io.Copy(dst, source)
	closeErr := dst.Close()
	require.NoError(t, err)
	require.NoError(t, closeErr)
	return dir, path
}

func workerTestAccount(t *testing.T) (*user.User, *syscall.Credential) {
	t.Helper()
	target, err := user.Lookup("nobody")
	if err != nil {
		t.Skipf("no nobody account on this system: %v", err)
	}
	uid, err := strconv.ParseUint(target.Uid, 10, 32)
	require.NoError(t, err)
	require.NotZero(t, uid)
	gid, err := strconv.ParseUint(target.Gid, 10, 32)
	require.NoError(t, err)
	return target, &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
}
