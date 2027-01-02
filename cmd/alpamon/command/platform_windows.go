package command

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/cmd/alpamon/command/register"
	"github.com/alpacax/alpamon/v2/cmd/alpamon/command/setup"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/svcdef"
	"github.com/alpacax/alpamon/v2/pkg/updater"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"golang.org/x/sys/windows/svc/eventlog"
)

func init() {
	setup.PrepareAgentDirectories = register.EnsureServiceDirectories
	utils.CheckInstallationIdentity = func() (string, error) {
		path, err := installationPath()
		if err != nil || path == "" {
			return "", err
		}
		return path, identity.CheckPermissions(filepath.Dir(path))
	}
}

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

func installationPath() (string, error) {
	working, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return db.InstallationPath(working, updater.MarkerPath())
}

func openConfiguredStore(ctx context.Context, configPath string) (*identity.Store, error) {
	if !strings.EqualFold(filepath.Dir(configPath), utils.ConfigDir()) {
		return identity.Open(ctx)
	}
	path, err := installationPath()
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, fmt.Errorf("data folder %s is missing. Run alpamon register --force with the workspace URL and token", utils.DataDir())
	}
	return identity.OpenAt(ctx, path)
}

// A clean stop during the recovery window must leave the service stopped.
func recoverInstallation(ctx context.Context, cause error) bool {
	if err := updater.RestorePrevious(identity.PinProgram); err != nil {
		message := fmt.Sprintf("Alpamon could not start. Previous program unavailable (%v). Repair the installation and run Start-Service alpamon.", err)
		serviceEvent(installationEvent(message, cause.Error()))
		return false
	}
	message := installationEvent("Alpamon rolled back the update.", utils.UpdateCheckReason(cause))
	serviceEvent(message)
	if waitForRecovery(ctx) {
		return true
	}
	// Windows may still be registering a new source during the first write.
	serviceEvent(message)
	return ctx.Err() != nil
}

func waitForRecovery(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	case <-time.After((svcdef.RecoveryResetSeconds + 1) * time.Second):
		return ctx.Err() != nil
	}
}

func reportServiceFailure(err error) {
	serviceEvent(installationEvent("Alpamon could not start.", err.Error()))
}

// An identity repair command must stay on the last line by itself.
func installationEvent(message, detail string) string {
	return message + " See https://docs.alpacax.com/reference/platforms/windows/\n" + detail
}

func serviceEvent(message string) {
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
	if writeErr := events.Error(100, message); writeErr != nil {
		log.Error().Err(writeErr).Msg("Cannot record service startup error.")
	}
}
