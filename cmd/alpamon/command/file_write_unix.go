//go:build !windows

package command

import (
	"os"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/spf13/cobra"
)

var fileWriteCmd = &cobra.Command{
	Use:          transferio.WriteWorkerCommand + " <destination> <temporary-name> <overwrite>",
	Hidden:       true,
	Args:         cobra.ExactArgs(3),
	SilenceUsage: true,
	Run: func(_ *cobra.Command, args []string) {
		if args[2] == transferio.WriteWorkerCleanup {
			os.Exit(transferio.RunWriteCleanup(args[0], args[1], os.Stderr))
		}
		commit := os.NewFile(3, "commit")
		os.Exit(transferio.RunWriteWorker(args[0], args[1], args[2] == "true", os.Stdin, commit, os.Stdout, os.Stderr))
	},
}
