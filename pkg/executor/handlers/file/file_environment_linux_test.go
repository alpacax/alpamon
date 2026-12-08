//go:build linux

package file

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFileReaderDoesNotInheritAgentEnvironment(t *testing.T) {
	dir := t.TempDir()
	const secretName = "ALPAMON_HELPER_SENTINEL"
	t.Setenv(secretName, "synthetic-service-secret")
	// A harmless stand-in observes only this test's synthetic environment value.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cat"), []byte("#!/bin/sh\nprintf '%s' \"$ALPAMON_HELPER_SENTINEL\"\n"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "stat"), []byte("#!/bin/sh\ntest -z \"$ALPAMON_HELPER_SENTINEL\" && printf '0\\n'\n"), 0700))
	t.Setenv("PATH", dir)
	stubFileHelpers(t, dir)
	input := filepath.Join(dir, "input")
	require.NoError(t, os.WriteFile(input, nil, 0600))
	// Select the same subprocess branch as a demoted requester without requiring root.
	reader, _, err := readFileAs(t.Context(), input, &syscall.SysProcAttr{})
	require.NoError(t, err)
	defer func() { _ = reader.Close() }()
	got, err := io.ReadAll(reader)
	require.NoError(t, err)
	assert.Empty(t, string(got), "a file helper must not inherit the agent service's secrets")
}

func TestFileWriterDoesNotInheritAgentEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ALPAMON_HELPER_SENTINEL", "synthetic-value")
	worker := filepath.Join(dir, "worker")
	script := "#!/bin/sh\nprintf '%s' \"$ALPAMON_HELPER_SENTINEL\" > \"" + filepath.Join(dir, "observed") + "\"\nprintf '1'\n/bin/cat >/dev/null\n/bin/dd bs=1 count=1 <&3 >/dev/null 2>/dev/null"
	require.NoError(t, os.WriteFile(worker, []byte(script), 0700))
	original := fileHelperCommand
	t.Cleanup(func() { fileHelperCommand = original })
	fileHelperCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		if len(args) > 0 && args[0] == transferio.WriteWorkerCommand {
			return exec.CommandContext(ctx, worker)
		}
		return original(ctx, name, args...)
	}
	require.NoError(t, writeFileAs(t.Context(), filepath.Join(dir, "output"), strings.NewReader("content"), &syscall.SysProcAttr{}, true))
	got, err := os.ReadFile(filepath.Join(dir, "observed"))
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestFileRemovalDoesNotInheritAgentEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ALPAMON_HELPER_SENTINEL", "synthetic-value")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "rm"), []byte("#!/bin/sh\nprintf '%s' \"$ALPAMON_HELPER_SENTINEL\" > \""+filepath.Join(dir, "observed")+"\"\n"), 0700))
	t.Setenv("PATH", dir)
	stubFileHelpers(t, dir)
	removeTemporaryAsRequester(t.Context(), filepath.Join(dir, ".output.alpamon-test"), &syscall.SysProcAttr{})
	got, err := os.ReadFile(filepath.Join(dir, "observed"))
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestFileCleanupDoesNotInheritAgentEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ALPAMON_HELPER_SENTINEL", "synthetic-value")
	// The stand-in rmdir records its environment and fails, so the walk also runs its sh check.
	observed := filepath.Join(dir, "observed")
	for _, name := range []string{"rmdir", "sh"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nprintf '%s' \"$ALPAMON_HELPER_SENTINEL\" >> \""+observed+"\"\nexit 1\n"), 0700))
	}
	t.Setenv("PATH", dir)
	stubFileHelpers(t, dir)
	created := filepath.Join(dir, "created")
	removeCreatedDirsAsRequester(t.Context(), created, created, &syscall.SysProcAttr{})
	got, err := os.ReadFile(observed)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func stubFileHelpers(t *testing.T, dir string) {
	t.Helper()
	original := fileHelperCommand
	t.Cleanup(func() { fileHelperCommand = original })
	fileHelperCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, filepath.Join(dir, filepath.Base(name)), args...)
		return cmd
	}
}

func TestFileHelperEnvironmentUsesSystemPath(t *testing.T) {
	env, err := fileHelperEnvironment(&syscall.SysProcAttr{})
	require.NoError(t, err)
	assert.Contains(t, env, "PATH=/usr/bin:/bin:/usr/sbin:/sbin")
}

func TestFileHelpersIgnoreInheritedCommandPath(t *testing.T) {
	dir := t.TempDir()
	observed := filepath.Join(dir, "observed")
	for _, name := range []string{"cat", "rm", "rmdir", "sh", "tee", "mkdir"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho called >> '"+observed+"'\nexit 1\n"), 0700))
	}
	t.Setenv("PATH", dir)
	path := filepath.Join(dir, "new", "output")
	attr := &syscall.SysProcAttr{}
	require.NoError(t, writeFileAs(t.Context(), path, strings.NewReader("content"), attr, true))
	reader, size, err := readFileAs(t.Context(), path, attr)
	require.NoError(t, err)
	assert.EqualValues(t, len("content"), size)
	got, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	assert.Equal(t, "content", string(got))
	require.NoError(t, os.Remove(path))
	removeCreatedDirsAsRequester(t.Context(), filepath.Join(dir, "new", "missing"), filepath.Join(dir, "new"), attr)
	_, err = os.Stat(filepath.Join(dir, "new"))
	assert.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Stat(observed)
	assert.ErrorIs(t, err, os.ErrNotExist)
}
