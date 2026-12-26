//go:build !windows

package command

import (
	"fmt"
	"os"
	"strconv"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/spf13/cobra"
)

var fileWriteCmd = &cobra.Command{
	Use:          transferio.WriteWorkerCommand + " <destination> <temporary-name> <overwrite> [size]",
	Hidden:       true,
	Args:         cobra.RangeArgs(3, 4),
	SilenceUsage: true,
	Run: func(_ *cobra.Command, args []string) {
		if args[2] == transferio.WriteWorkerCleanup {
			os.Exit(transferio.RunWriteCleanup(args[0], args[1], os.Stderr))
		}
		var size int64
		if len(args) == 4 {
			parsed, err := strconv.ParseInt(args[3], 10, 64)
			if err != nil || parsed <= 0 {
				_, _ = fmt.Fprintln(os.Stderr, "invalid file size")
				os.Exit(1)
			}
			size = parsed
		}
		commit := os.NewFile(3, "commit")
		os.Exit(transferio.RunWriteWorker(args[0], args[1], args[2] == "true", size, os.Stdin, commit, os.Stdout, os.Stderr))
	},
}
