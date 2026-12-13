package runner

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFileEntrypointReportsUnreachableWorkerBinary(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "alpamon")
	require.NoError(t, os.WriteFile(executable, nil, 0600))

	err := copyFileEntrypointWorker(t.Context(), io.Discard, executable, "unused", "test-account", &syscall.SysProcAttr{})

	require.ErrorIs(t, err, os.ErrPermission)
	assert.ErrorContains(t, err, "run-as account test-account cannot reach the Alpamon binary")
	assert.ErrorContains(t, err, executable)
}
