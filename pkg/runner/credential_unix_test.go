//go:build !windows

package runner

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func makeWorkerTestDirectory(t *testing.T) string {
	t.Helper()
	// Short enough for macOS Unix sockets and traversable by a demoted worker.
	base, err := os.MkdirTemp("/tmp", "alpw")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	require.NoError(t, os.Chmod(base, 0755))
	return base
}

func copyWorkerTestExecutable(t *testing.T, dir, executable string) string {
	t.Helper()
	src, err := os.Open(executable)
	require.NoError(t, err)
	defer func() { _ = src.Close() }()
	path := filepath.Join(dir, "worker-test")
	dst, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0755)
	require.NoError(t, err)
	_, err = io.Copy(dst, src)
	closeErr := dst.Close()
	require.NoError(t, err)
	require.NoError(t, closeErr)
	return path
}

func runWithCredential(t *testing.T, cred *syscall.Credential, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: cred}
	out, err := cmd.Output()
	require.NoError(t, err)
	return strings.TrimSpace(string(out))
}
