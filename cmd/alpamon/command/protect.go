package command

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/retry"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/collector"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/db/ent"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/identity/primary"
	"github.com/alpacax/alpamon/v2/pkg/migrate"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

// errOtherServer means that a handoff does not belong in the configuration.
var errOtherServer = errors.New("the configuration names another server now")

// protectInstallation reports whether the configured server is bound to an
// installation key. From then on no request leaves without a lease. A server and
// credential from an approved claim go into settings and the configuration first,
// and the store keeps the credential until it is safe there. Call it before
// anything reads the server credentials.
func protectInstallation(ctx context.Context, store *identity.Store, settings *config.Settings) (bool, error) {
	handoff, found, err := store.PendingHandoff(ctx, settings.ID)
	if errors.Is(err, identity.ErrReplaced) {
		return false, fmt.Errorf("%s is from before this host took over another server in Alpacon (%w). Put the current file back and start Alpamon again, "+
			"or register this host as a new server: alpamon register --force --url %s --token <token>", settings.ConfigPath, err, settings.ServerURL)
	}
	if err != nil {
		return false, err
	}
	if found && handoff.ServerID == settings.ID && handoff.Secret == settings.Key {
		if err := store.FinishHandoff(ctx, settings.ID); err != nil {
			log.Warn().Err(err).Msg("Failed to delete the stored copy of the server credential. The next start tries again.")
		}
	} else if found {
		if !sameServer(settings.ServerURL, handoff) {
			return false, keptApart(*settings, handoff)
		}
		if err := adopt(ctx, store, *settings, handoff); err != nil {
			// The store still has them, so the next start can save them.
			log.Error().Err(err).Msg("Failed to save the new server identity.")
		}
		settings.ID, settings.Key = handoff.ServerID, handoff.Secret
		config.InitSettings(*settings)
	}
	_, err = store.Binding(ctx, settings.ID)
	if errors.Is(err, identity.ErrNotBound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	agentlease.Agent.Protect()
	return true, nil
}

// saveCredentials writes handoff into the configuration that settings came from.
// The file can have changed since then, and another server's keeps its own.
func saveCredentials(settings config.Settings, handoff identity.Handoff) error {
	path := settings.ConfigPath
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat conf: %w", err)
	}
	body, err := config.ReplaceCredentials(path, handoff.ServerID, handoff.Secret)
	if err != nil {
		return err
	}
	current, err := config.ReadServer(path)
	if err != nil {
		return err
	}
	sameURL := sameServer(current.URL, handoff)
	if sameURL && current.ID == handoff.ServerID && current.Key == handoff.Secret {
		return nil
	}
	if !sameURL || current.ID != settings.ID {
		return keptApart(settings, handoff)
	}
	return migrate.WriteConfAtomic(path, body, info.Mode().Perm())
}

func sameServer(url string, handoff identity.Handoff) bool {
	return config.NormalizeServerURL(url) == config.NormalizeServerURL(handoff.ServerURL)
}

func keptApart(settings config.Settings, handoff identity.Handoff) error {
	return fmt.Errorf("%w: %s keeps its credential, and this host still stores the new one. "+
		"To use it, put the file with url = %s and id = %s back and start Alpamon again", errOtherServer, settings.ConfigPath, handoff.ServerURL, settings.ID)
}

// startupExitCode keeps systemd from restarting the agent into a failure that only
// an operator can clear. launchd (KeepAlive) and Windows have no exit code for that,
// so there the service manager still restarts it.
func startupExitCode(err error) int {
	if errors.Is(err, identity.ErrReplaced) || errors.Is(err, errOtherServer) {
		return utils.ConfigErrorExitCode
	}
	return utils.StartupExitCode(err)
}

// adopt moves the credential of an approved claim from the store to the
// configuration. The stored copy must not outlive the move: a later start would
// put it over a newer credential.
func adopt(ctx context.Context, store *identity.Store, settings config.Settings, handoff identity.Handoff) error {
	if err := saveCredentials(settings, handoff); err != nil {
		return err
	}
	err := utils.SyncDirectory(filepath.Dir(settings.ConfigPath))
	if err == nil {
		err = store.FinishHandoff(ctx, handoff.ServerID)
	}
	if err != nil {
		log.Warn().Err(err).Msg("Failed to delete the stored copy of the server credential. The next start tries again.")
	}
	return nil
}

func newPrimaryLink(store *identity.Store, session *scheduler.Session, settings config.Settings, restart func()) *primary.Runtime {
	return primary.New(primary.Config{
		Store: store, Lease: agentlease.Agent, Client: session.Client,
		ServerURL: session.BaseURL, ServerID: settings.ID, Authorization: session.Authorization,
		Adopt: func(handoff identity.Handoff) error {
			defer restart()
			return adopt(context.Background(), store, settings, handoff)
		},
	})
}

// startCollector starts the collection of metrics. Its settings need a lease, so a
// protected agent has wsClient ask for the start once it is admitted.
func startCollector(session *scheduler.Session, client *ent.Client, ctxManager *agent.ContextManager, wsClient *runner.WebsocketClient) *collector.Collector {
	if agentlease.Agent.Protected() {
		onceAdmitted(ctxManager, "metrics after admission", func(context.Context) { wsClient.RestartCollector() })
		return nil
	}
	metricCollector := collector.InitCollector(session, client, ctxManager)
	if metricCollector != nil {
		metricCollector.Start()
	}
	return metricCollector
}

const (
	collectorRetryInitial = 5 * time.Second
	collectorRetryMax     = 10 * time.Minute
)

// collectorStarts starts the collector again when wsClient asks for it.
type collectorStarts struct {
	session    *scheduler.Session
	client     *ent.Client
	ctxManager *agent.ContextManager
	wsClient   *runner.WebsocketClient
	backoff    retry.ExponentialBackoff
}

func newCollectorStarts(session *scheduler.Session, client *ent.Client, ctxManager *agent.ContextManager, wsClient *runner.WebsocketClient) *collectorStarts {
	return &collectorStarts{
		session: session, client: client, ctxManager: ctxManager, wsClient: wsClient,
		backoff: retry.ExponentialBackoff{InitialInterval: collectorRetryInitial, MaxInterval: collectorRetryMax},
	}
}

// replace starts a collector with the current config and returns the one that runs
// then. The replacement comes first: a bad config (e.g. a check type this build does
// not know about) must not leave the agent without a collector.
func (s *collectorStarts) replace(running *collector.Collector) *collector.Collector {
	next := collector.InitCollector(s.session, s.client, s.ctxManager)
	if next == nil {
		log.Error().Msg("Failed to initialize the collector with the current config. A collector that was running keeps running.")
		if running == nil && agentlease.Agent.Protected() {
			// This was the first start, and nobody asks for another one.
			time.AfterFunc(s.backoff.NextBackOff(), s.wsClient.RestartCollector)
		}
		return running
	}
	if running != nil {
		running.Stop()
	}
	next.Start()
	return next
}

// commitOnceAdmitted reports the system as soon as a connection gives the lease
// that the report needs. That can take until an administrator decides a claim.
func commitOnceAdmitted(session *scheduler.Session, ctxManager *agent.ContextManager) {
	onceAdmitted(ctxManager, "system commit after admission", func(ctx context.Context) {
		commissioned, err := session.WaitCommissioned(ctx)
		if err != nil {
			return
		}
		runner.CommitAsync(session, commissioned, ctxManager)
	})
}

// onceAdmitted runs work after the first connection that gives a lease.
func onceAdmitted(ctxManager *agent.ContextManager, name string, work func(context.Context)) {
	safego.Go(name, func() {
		ctx := ctxManager.Root()
		if _, err := agentlease.Agent.Wait(ctx); err == nil {
			work(ctx)
		}
	}, nil)
}
