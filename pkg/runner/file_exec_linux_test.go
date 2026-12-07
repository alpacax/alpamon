package runner

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrepareFileCommandWithAgentInPrivateDirectory(t *testing.T) {
	skipIfNoVerifiedFileExec(t)
	if os.Geteuid() != 0 {
		t.Skip("requires a root agent and a non-root target")
	}
	uid, gid := lookupNobodyIDs(t)
	const fixture = "private-agent-directory"
	if len(os.Args) != 6 || os.Args[4] != fixture {
		base := makeWorkerTestDirectory(t)
		private := t.TempDir()
		require.NoError(t, os.Chmod(private, 0700))
		executable, err := os.Executable()
		require.NoError(t, err)
		executable = copyWorkerTestExecutable(t, private, executable)
		cmd := exec.CommandContext(t.Context(), executable, "-test.run=^"+t.Name()+"$", "-test.v", "--", fixture, base)
		cmd.Env = []string{}
		output, err := cmd.CombinedOutput()
		if errors.Is(err, syscall.EACCES) {
			t.Skipf("cannot execute the copied test binary from the temporary directory (possibly mounted noexec): %v", err)
		}
		require.NoError(t, err, "%s", output)
		assert.Contains(t, string(output), "--- PASS: "+t.Name())
		return
	}

	group, err := user.LookupGroupId(fmt.Sprint(gid))
	require.NoError(t, err)
	path := filepath.Join(os.Args[5], "script")
	content := []byte("printf 'fixture\\n'\n")
	require.NoError(t, os.WriteFile(path, content, 0644))
	cr := &CommandRunner{command: fileCommand(t, "", path, "/bin/sh", nil, digestOf(content))}
	cr.command.User = "nobody"
	cr.command.Group = group.Name

	// Inspect /tmp during startup as well as after the workers exit so a
	// staged binary that is cleaned up after Wait still fails this check.
	before := fileWorkerTempEntries(t, uid)
	unrelated, err := os.CreateTemp("/tmp", "alpamon-unrelated-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(unrelated.Name()) })
	require.NoError(t, unrelated.Close())
	starts := 0
	ctx := common.WithProcessObserver(t.Context(), func(_ string, _ int) {
		starts++
		assert.Subset(t, before, fileWorkerTempEntries(t, uid), "worker startup added files under /tmp")
	})
	args, refusal := cr.prepareFileCommand(ctx)
	require.Nil(t, refusal, "%v", refusal)
	require.NotNil(t, args)
	t.Cleanup(func() { _ = args.VerifiedFile.Close() })
	assert.Equal(t, "fixture\n", runVerifiedFile(t, args.VerifiedFile))

	require.NoError(t, os.Chmod(path, 0600))
	deniedArgs, refusal := cr.prepareFileCommand(ctx)
	require.NotNil(t, refusal)
	assert.Nil(t, deniedArgs)
	assert.Equal(t, FileOpenFailedCode, refusal.code)
	assert.ErrorContains(t, refusal.err, "permission denied")
	assert.Equal(t, 2, starts)
	assert.Subset(t, before, fileWorkerTempEntries(t, uid), "workers left files under /tmp")
}

func fileWorkerTempEntries(t *testing.T, uid uint32) []string {
	t.Helper()
	entries, err := os.ReadDir("/tmp")
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "alpamon-file-worker-") {
			names = append(names, entry.Name())
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		require.NoError(t, err)
		stat, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		if stat.Uid == uid {
			names = append(names, entry.Name())
		}
	}
	return names
}
