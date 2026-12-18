package extract

import (
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/spf13/cobra"
)

// ExtractCmd is the subcommand for the allow_unzip extraction. It is invoked
// by the main alpamon process with demoted user credentials, so the extracted
// files and directories belong to the requesting user and the extraction
// cannot write over paths that user could not have touched.
//
// It takes the source path rather than an inherited descriptor: opening it
// here is what keeps the agent from resolving a path the requesting user
// controls. See utils.RunExtractWorker.
var ExtractCmd = &cobra.Command{
	Use:   "extract <srcPath> <destDir> [overwrite]",
	Short: "Extract worker subprocess for WebFTP allow_unzip",
	Args: func(cmd *cobra.Command, args []string) error {
		if err := cobra.RangeArgs(2, 3)(cmd, args); err != nil {
			return err
		}
		if len(args) == 3 && args[2] != "true" && args[2] != "false" {
			return errors.New("overwrite must be true or false")
		}
		return nil
	},
	SilenceUsage: true,
	Run: func(cmd *cobra.Command, args []string) {
		ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM)
		code := utils.RunExtractWorkerWithOverwrite(ctx, args[0], args[1], os.Stderr, transferio.WorkerProgress(), allowOverwrite(args))
		stop()
		os.Exit(code)
	},
}

// Older parents pass only the paths and cannot convey permission to replace.
func allowOverwrite(args []string) bool {
	return len(args) == 3 && args[2] == "true"
}
