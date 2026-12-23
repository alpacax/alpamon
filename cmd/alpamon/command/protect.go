package command

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/identity/primary"
	"github.com/alpacax/alpamon/v2/pkg/migrate"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/rs/zerolog/log"
)

// protectInstallation reports whether the configured server is bound to an
// installation key. From then on no request leaves without a lease. A handoff
// that the last run did not finish is put into settings first. Call it before
// anything reads the server credentials.
func protectInstallation(ctx context.Context, store *identity.Store, settings *config.Settings) (bool, error) {
	handoff, found, err := store.PendingHandoff(ctx, settings.ID)
	if err != nil {
		return false, err
	}
	if found && (handoff.ServerID != settings.ID || handoff.Secret != settings.Key) {
		if err := saveCredentials(settings.ConfigPath, handoff); err != nil {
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

func saveCredentials(path string, handoff identity.Handoff) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat conf: %w", err)
	}
	body, err := config.ReplaceCredentials(path, handoff.ServerID, handoff.Secret)
	if err != nil {
		return err
	}
	return migrate.WriteConfAtomic(path, body, info.Mode().Perm())
}

func newPrimaryLink(store *identity.Store, session *scheduler.Session, settings config.Settings, restart func()) *primary.Runtime {
	return primary.New(primary.Config{
		Store: store, Lease: agentlease.Agent, Client: session.Client,
		ServerURL: session.BaseURL, ServerID: settings.ID, Authorization: session.Authorization,
		Adopt: func(handoff identity.Handoff) error {
			defer restart()
			return saveCredentials(settings.ConfigPath, handoff)
		},
	})
}

// commitOnceAdmitted reports the system as soon as a connection gives the lease
// that the report needs. That can take until an administrator decides a claim.
func commitOnceAdmitted(session *scheduler.Session, ctxManager *agent.ContextManager) {
	safego.Go("system commit after admission", func() {
		ctx := ctxManager.Root()
		if _, err := agentlease.Agent.Wait(ctx); err != nil {
			return
		}
		commissioned, err := session.WaitCommissioned(ctx)
		if err != nil {
			return
		}
		runner.CommitAsync(session, commissioned, ctxManager)
	}, nil)
}
