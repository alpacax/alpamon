//go:build !windows

package file

import (
	"context"
	"os"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/alpacax/alpamon/v2/pkg/utils"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == extractWorkerCommand {
		os.Exit(utils.RunExtractWorker(context.Background(), os.Args[2], os.Args[3], os.Stderr, transferio.WorkerProgress()))
	}
	if len(os.Args) == 2 && os.Args[1] == archiveWorkerCommand {
		os.Exit(utils.RunArchiveWorker(context.Background(), os.Stdin, os.Stdout, os.Stderr, transferio.WorkerProgress()))
	}
	if len(os.Args) == 5 && os.Args[1] == transferio.WriteWorkerCommand {
		commit := os.NewFile(3, "commit")
		os.Exit(transferio.RunWriteWorker(os.Args[2], os.Args[3], os.Args[4] == "true", os.Stdin, commit, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}
