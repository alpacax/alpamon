package file

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestTransferCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "output")
	require.NoError(t, unix.Mkfifo(path, 0600))
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = reader.Close() }()
	defer func() { _ = writer.Close() }()
	require.NoError(t, reader.SetReadDeadline(time.Now().Add(5*time.Second)))

	original := fileHelperCommand
	t.Cleanup(func() { fileHelperCommand = original })
	fileHelperCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		if name != "/bin/sh" || len(args) < 2 || !strings.Contains(args[1], "tee ") {
			return original(ctx, name, args...)
		}
		cmd := exec.CommandContext(ctx, name, "-c", `tee "$1" >/dev/null &
child=$!
printf '%s %s\n' "$$" "$child" >&3
wait "$child"`, "sh", path)
		cmd.ExtraFiles = []*os.File{writer}
		return cmd
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- writeFileAs(ctx, path, strings.NewReader("fixture"), &syscall.SysProcAttr{}, true)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("transfer did not return")
		}
	}()
	var shell, helper int
	_, err = fmt.Fscan(reader, &shell, &helper)
	require.NoError(t, err)
	fds := make([]unix.PollFd, 0, 2)
	for _, pid := range []int{shell, helper} {
		fd, err := unix.PidfdOpen(pid, 0)
		require.NoError(t, err)
		defer func() {
			_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
			_ = unix.Close(fd)
		}()
		fds = append(fds, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
	}

	cancel()
	for i := range fds {
		n, err := unix.Poll(fds[i:i+1], 2000)
		require.NoError(t, err)
		assert.Equal(t, 1, n, "transfer process %d must exit", i)
	}
}
