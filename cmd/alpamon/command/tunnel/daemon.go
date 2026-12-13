//go:build !windows

package tunnel

import (
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/spf13/cobra"
)

// TunnelDaemonCmd is the subcommand for running the tunnel daemon subprocess.
// It is invoked by the main Alpamon process, demoted to nobody when that process runs as root.
var TunnelDaemonCmd = &cobra.Command{
	Use:   "tunnel-daemon <socketPath>",
	Short: "Tunnel daemon subprocess for multiplexed TCP relay",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		useDirFD, err := cmd.Flags().GetBool("socket-dir-fd")
		if err != nil {
			return err
		}
		if useDirFD {
			return runner.RunTunnelDaemonAt(args[0])
		}
		runner.RunTunnelDaemon(args[0])
		return nil
	},
}

func init() {
	TunnelDaemonCmd.Flags().Bool("socket-dir-fd", false, "Use the inherited socket directory")
	_ = TunnelDaemonCmd.Flags().MarkHidden("socket-dir-fd")
}
