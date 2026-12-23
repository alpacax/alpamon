package command

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testConf = "[server]\nurl = https://alpacon.example.com\nid = 'SERVER'\nkey = old-key\n\n[ssl]\nverify = true\n"

func protectFixture(t *testing.T, serverID string) (*identity.Store, *config.Settings) {
	t.Helper()
	agent, settings := agentlease.Agent, config.GlobalSettings
	agentlease.Agent = &agentlease.Lease{}
	t.Cleanup(func() { agentlease.Agent, config.GlobalSettings = agent, settings })
	store, err := identity.OpenAt(t.Context(), filepath.Join(t.TempDir(), "alpamon.db"))
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := store.Close(); !errors.Is(err, identity.ErrStoreClosed) {
			assert.NoError(t, err)
		}
	})
	path := filepath.Join(t.TempDir(), "alpamon.conf")
	require.NoError(t, os.WriteFile(path, []byte(testConf), 0o600))
	return store, &config.Settings{ConfigPath: path, ID: serverID, Key: "old-key"}
}

func bindServer(t *testing.T, store *identity.Store, serverID string) {
	t.Helper()
	attempt, err := store.PrepareRegistration(t.Context())
	require.NoError(t, err)
	attempt, err = store.SealRegistration(t.Context(), attempt.ID, identity.Registration{
		Name: "test", Platform: "debian", Fingerprint: identity.Fingerprint{Version: 1, Platform: "linux"},
	})
	require.NoError(t, err)
	require.NoError(t, store.BindRegistration(t.Context(), attempt.ID, uuid.NewString(), serverID, false))
}

func TestOnlyABoundServerIsProtected(t *testing.T) {
	bound := uuid.NewString()
	store, settings := protectFixture(t, uuid.NewString())
	before := *settings
	for range 2 { // a key for another server, as after a move, protects nothing here
		protected, err := protectInstallation(t.Context(), store, settings)
		require.NoError(t, err)
		assert.False(t, protected)
		assert.False(t, agentlease.Agent.Protected())
		assert.Equal(t, before, *settings)
		conf, err := os.ReadFile(settings.ConfigPath)
		require.NoError(t, err)
		assert.Equal(t, testConf, string(conf))
		if _, err := store.Binding(t.Context(), bound); err != nil {
			bindServer(t, store, bound)
		}
	}
	settings.ID = bound
	protected, err := protectInstallation(t.Context(), store, settings)
	require.NoError(t, err)
	assert.True(t, protected)
	assert.True(t, agentlease.Agent.Protected())
}

func TestAnUnreadableBindingStopsTheStart(t *testing.T) {
	server := uuid.NewString()
	store, settings := protectFixture(t, server)
	bindServer(t, store, server)
	require.NoError(t, store.Close())
	_, err := protectInstallation(t.Context(), store, settings)
	require.Error(t, err, "an agent that cannot tell must not connect unprotected")
	assert.False(t, agentlease.Agent.Protected())
}

func TestAHandoffReachesTheConfiguration(t *testing.T) {
	for name, replace := range map[string]bool{"new server": false, "replacement": true} {
		t.Run(name, func(t *testing.T) {
			ctx, source := t.Context(), uuid.NewString()
			target := uuid.NewString()
			if replace {
				target = source
			}
			store, settings := protectFixture(t, source)
			bindServer(t, store, source)
			_, err := store.ProposeCandidate(ctx, source, uuid.NewString())
			require.NoError(t, err)
			claim := uuid.NewString()
			require.NoError(t, store.SetCase(ctx, source, claim))
			secret, err := store.PrepareHandoff(ctx, claim)
			require.NoError(t, err)
			require.NoError(t, store.CommitHandoff(ctx, source, target))

			// The process ended before it could write the configuration.
			protected, err := protectInstallation(ctx, store, settings)
			require.NoError(t, err)
			assert.True(t, protected)
			assert.Equal(t, target, settings.ID)
			assert.True(t, settings.Key == secret)
			assert.Equal(t, target, config.GlobalSettings.ID)
			saved, err := config.ReadServer(settings.ConfigPath)
			require.NoError(t, err)
			assert.Equal(t, "https://alpacon.example.com", saved.URL)
			assert.Equal(t, target, saved.ID)
			assert.True(t, saved.Key == secret)
			info, err := os.Stat(settings.ConfigPath)
			require.NoError(t, err)
			assert.Zero(t, info.Mode().Perm()&0o077)

			// A configuration that cannot be written does not stop the agent.
			settings.ID, settings.Key, settings.ConfigPath = source, "old-key", filepath.Join(t.TempDir(), "missing")
			protected, err = protectInstallation(ctx, store, settings)
			require.NoError(t, err)
			assert.True(t, protected)
			assert.Equal(t, target, settings.ID)
			assert.True(t, settings.Key == secret)
		})
	}
}
