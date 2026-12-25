//go:build !windows

package file

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 5 && os.Args[1] == extractWorkerCommand {
		os.Exit(utils.RunExtractWorkerWithOverwrite(context.Background(), os.Args[2], os.Args[3], os.Stderr, transferio.WorkerProgress(), os.Args[4] == "true"))
	}
	if len(os.Args) == 2 && os.Args[1] == archiveWorkerCommand {
		os.Exit(utils.RunArchiveWorker(context.Background(), os.Stdin, os.Stdout, os.Stderr, transferio.WorkerProgress()))
	}
	if len(os.Args) >= 5 && os.Args[1] == transferio.WriteWorkerCommand {
		if os.Args[4] == transferio.WriteWorkerCleanup {
			os.Exit(transferio.RunWriteCleanup(os.Args[2], os.Args[3], os.Stderr))
		}
		var size int64
		if len(os.Args) == 6 {
			size, _ = strconv.ParseInt(os.Args[5], 10, 64)
		}
		commit := os.NewFile(3, "commit")
		os.Exit(transferio.RunWriteWorker(os.Args[2], os.Args[3], os.Args[4] == "true", size, os.Stdin, commit, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func useAccessibleFileWorker(t *testing.T) {
	t.Helper()
	// A root-run test binary can live below a private Go build directory.
	dir, err := os.MkdirTemp("/tmp", "alpamon-file-worker-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	require.NoError(t, os.Chmod(dir, 0755))
	path := filepath.Join(dir, "file.test")
	executable, err := os.Executable()
	require.NoError(t, err)
	source, err := os.Open(executable)
	require.NoError(t, err)
	defer func() { _ = source.Close() }()
	worker, err := os.Create(path)
	require.NoError(t, err)
	_, copyErr := io.Copy(worker, source)
	closeErr := worker.Close()
	require.NoError(t, copyErr)
	require.NoError(t, closeErr)
	require.NoError(t, os.Chmod(path, 0555))

	original := fileHelperCommand
	t.Cleanup(func() { fileHelperCommand = original })
	fileHelperCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		if len(args) > 0 && args[0] == transferio.WriteWorkerCommand {
			name = path
		}
		return original(ctx, name, args...)
	}
}
