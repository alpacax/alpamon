package command

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"golang.org/x/sys/windows/svc/eventlog"
)

// platformCommands returns no subcommands: tunnel-daemon is Unix-only, since
// the Windows relay dials in process and never spawns a daemon.
func platformCommands() []*cobra.Command {
	return nil
}

func setupSignalHandler(ctxManager *agent.ContextManager) {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt)
	go func() {
		<-sigChan
		ctxManager.Shutdown()
	}()
}

// restartAgent on Windows spawns a new process and exits.
// Windows does not support syscall.Exec (process replacement).
//
// When running under the Service Control Manager, we instead rely on
// SCM's Recovery Actions to relaunch alpamon. Spawning a child while
// the SCM thinks we're a running service would fight the service's
// lifecycle; exiting with a non-zero status lets SCM notice the
// "failure" and restart us with the newly-installed binary.
func restartAgent() {
	if runningAsWindowsService() {
		log.Warn().Msgf(
			"%s is exiting with status 1 so SCM Recovery Actions restart it with the newly-installed binary. "+
				"If Recovery Actions are not configured the service will remain stopped; "+
				"re-run 'alpamon register' to apply the recommended configuration.", name,
		)
		os.Exit(1)
	}
	executable, err := os.Executable()
	if err != nil {
		log.Error().Err(err).Msgf("Failed to restart the %s.", name)
		return
	}
	cmd := exec.Command(executable, os.Args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		log.Error().Err(err).Msgf("Failed to restart the %s.", name)
		return
	}
	os.Exit(0)
}

func openConfiguredStore(ctx context.Context, configPath string) (*identity.Store, error) {
	if !strings.EqualFold(filepath.Dir(configPath), utils.ConfigDir()) {
		return identity.Open(ctx)
	}
	path, err := db.Path()
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(filepath.Dir(path), utils.DataDir()) {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			working, err := filepath.Abs(filepath.Base(path))
			if err != nil {
				return nil, err
			}
			_, pending := os.Lstat(filepath.Join(utils.DataDir(), "upgrade.pending"))
			_, old := os.Lstat(working)
			_, identityErr := os.Lstat(filepath.Join(utils.DataDir(), "identity"))
			if errors.Is(identityErr, os.ErrNotExist) && (!errors.Is(pending, os.ErrNotExist) || !errors.Is(old, os.ErrNotExist)) {
				path = working
			}
		}
	}
	if !strings.EqualFold(filepath.Dir(path), utils.DataDir()) {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) || err == nil && (!info.Mode().IsRegular() || info.Size() == 0) {
			return nil, utils.FolderError(utils.ConfigDir())
		}
		if err != nil {
			return nil, err
		}
	}
	return identity.OpenAt(ctx, path)
}

func reportServiceFailure(err error) {
	if !runningAsWindowsService() {
		return
	}
	const source = "Alpamon"
	_ = eventlog.InstallAsEventCreate(source, eventlog.Error)
	events, openErr := eventlog.Open(source)
	if openErr != nil {
		log.Error().Err(openErr).Msg("Cannot open the Windows Application log.")
		return
	}
	defer func() { _ = events.Close() }()
	message := fmt.Sprintf("Alpamon could not start. %v See https://docs.alpacax.com/reference/platforms/windows/", err)
	if writeErr := events.Error(100, message); writeErr != nil {
		log.Error().Err(writeErr).Msg("Cannot record service startup error.")
	}
}
