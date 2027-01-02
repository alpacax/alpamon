//go:build !windows

package command

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/alpacax/alpamon/v2/cmd/alpamon/command/tunnel"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

// platformCommands returns the subcommands that exist on Unix only.
func platformCommands() []*cobra.Command {
	return []*cobra.Command{tunnel.TunnelDaemonCmd, fileWriteCmd, {
		Use:          "file-entrypoint <path>",
		Hidden:       true,
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceErrors = true
			return runner.RunFileEntrypointWorker(os.Stdout, cmd.ErrOrStderr(), args[0])
		},
	}}
}

func setupSignalHandler(ctxManager *agent.ContextManager) {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		ctxManager.Shutdown()
	}()
}

func restartAgent() {
	executable, err := os.Executable()
	if err != nil {
		log.Error().Err(err).Msgf("Failed to restart the %s.", name)
		return
	}
	err = syscall.Exec(executable, os.Args, os.Environ())
	if err != nil {
		log.Error().Err(err).Msgf("Failed to restart the %s.", name)
	}
}

func openConfiguredStore(ctx context.Context, _ string) (*identity.Store, error) {
	return identity.Open(ctx)
}

func reportServiceFailure(error) {}

func recoverInstallation(context.Context, error) bool { return false }
