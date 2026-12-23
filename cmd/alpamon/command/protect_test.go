package command

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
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

// handOff gives this installation the server target after a claim on source.
func handOff(t *testing.T, store *identity.Store, source, target string) (secret string) {
	t.Helper()
	ctx, claim := t.Context(), uuid.NewString()
	_, err := store.ProposeCandidate(ctx, source, uuid.NewString())
	require.NoError(t, err)
	require.NoError(t, store.SetCase(ctx, source, claim))
	secret, err = store.PrepareHandoff(ctx, claim)
	require.NoError(t, err)
	require.NoError(t, store.CommitHandoff(ctx, source, target))
	return secret
}

func admit(t *testing.T, store *identity.Store, server string) {
	t.Helper()
	binding, err := store.Binding(t.Context(), server)
	require.NoError(t, err)
	require.NoError(t, store.AcceptKey(t.Context(), server, binding.Keys[0]))
}

func TestAnUnsavedCredentialOutlivesTheAdmission(t *testing.T) {
	for name, replace := range map[string]bool{"new server": false, "replacement": true} {
		t.Run(name, func(t *testing.T) {
			source, target := uuid.NewString(), uuid.NewString()
			if replace {
				target = source
			}
			store, settings := protectFixture(t, source)
			writable := settings.ConfigPath
			bindServer(t, store, source)
			secret := handOff(t, store, source, target)
			for range 3 { // each start admits a connection, and none can save the configuration
				settings = &config.Settings{ConfigPath: filepath.Join(t.TempDir(), "missing"), ID: source, Key: "old-key"}
				protected, err := protectInstallation(t.Context(), store, settings)
				require.NoError(t, err)
				require.True(t, protected)
				require.Equal(t, target, settings.ID)
				require.True(t, settings.Key == secret)
				admit(t, store, target)
			}
			settings = &config.Settings{ConfigPath: writable, ID: source, Key: "old-key"}
			_, err := protectInstallation(t.Context(), store, settings)
			require.NoError(t, err)
			saved, err := config.ReadServer(writable)
			require.NoError(t, err)
			assert.Equal(t, target, saved.ID)
			assert.True(t, saved.Key == secret)
		})
	}
}

func TestARestoredConfigurationNeverStartsUnprotected(t *testing.T) {
	source, second, third := uuid.NewString(), uuid.NewString(), uuid.NewString()
	store, settings := protectFixture(t, source)
	bindServer(t, store, source)
	handOff(t, store, source, second)
	for range 2 { // the first start saves the configuration, the second one finds it saved
		_, err := protectInstallation(t.Context(), store, settings)
		require.NoError(t, err)
	}
	admit(t, store, second)
	agentlease.Agent = &agentlease.Lease{}
	restored := &config.Settings{ConfigPath: settings.ConfigPath, ID: source, Key: "old-key"}
	_, err := protectInstallation(t.Context(), store, restored)
	require.ErrorIs(t, err, identity.ErrReplaced)
	assert.ErrorContains(t, err, second)
	assert.Equal(t, source, restored.ID)

	// While the store still has the last credential, any older configuration gets it.
	secret := handOff(t, store, second, third)
	for _, old := range []string{source, second} {
		restored = &config.Settings{ConfigPath: settings.ConfigPath, ID: old, Key: "old-key"}
		protected, err := protectInstallation(t.Context(), store, restored)
		require.NoError(t, err)
		assert.True(t, protected)
		assert.Equal(t, third, restored.ID)
		assert.True(t, restored.Key == secret)
	}
}

func TestMetricsStartWithTheFirstAdmission(t *testing.T) {
	previous := agentlease.Agent
	t.Cleanup(func() { agentlease.Agent = previous })
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("[]"))
	}))
	t.Cleanup(server.Close)
	session := &scheduler.Session{BaseURL: server.URL, Client: server.Client()}
	ctxManager := agent.NewContextManager()
	t.Cleanup(ctxManager.Shutdown)

	agentlease.Agent = &agentlease.Lease{}
	client := runner.NewWebsocketClient(nil, nil, nil)
	running := startCollector(session, nil, ctxManager, client)
	require.NotNil(t, running)
	running.Stop()
	assert.EqualValues(t, 1, requests.Load())
	assert.Empty(t, client.CollectorRestartChan)

	agentlease.Agent = &agentlease.Lease{}
	agentlease.Agent.Protect()
	start := time.Now()
	require.Nil(t, startCollector(session, nil, ctxManager, client))
	assert.Less(t, time.Since(start), time.Second, "the start waited for a grant that comes later")
	assert.EqualValues(t, 1, requests.Load())
	assert.Empty(t, client.CollectorRestartChan)
	agentlease.Agent.Install("", "", agentlease.Now().Add(time.Minute))
	select {
	case <-client.CollectorRestartChan:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing starts the metrics")
	}
}

// endLink reports when the shutdown ends the grant of the primary connection.
type endLink struct {
	runner.PrimaryLink
	stop func()
}

func (l endLink) Stop() { l.stop() }

func TestTheGrantOutlivesTheReplies(t *testing.T) {
	agentBefore, settings := agentlease.Agent, config.GlobalSettings
	t.Cleanup(func() { agentlease.Agent, config.GlobalSettings = agentBefore, settings })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _, _ = conn.ReadMessage()
	}))
	t.Cleanup(server.Close)
	config.GlobalSettings = config.Settings{ServerURL: server.URL, ControlWSPath: "ws" + strings.TrimPrefix(server.URL, "http")}
	agentlease.Agent = &agentlease.Lease{}
	agentlease.Agent.Protect()
	agentlease.Agent.Install("", "", agentlease.Now().Add(time.Minute))

	control := runner.NewControlClient()
	require.NoError(t, control.Connect(t.Context()))
	client := runner.NewWebsocketClient(nil, nil, nil)
	stopped := 0
	client.SetPrimaryLink(endLink{stop: func() {
		stopped++
		// The replies go out over the control connection, which closes after the last one.
		assert.False(t, control.IsConnected(), "the grant ended while replies could be on their way")
	}})
	gracefulShutdown(nil, client, control, nil, nil, nil, nil, filepath.Join(t.TempDir(), "pid"))
	assert.Equal(t, 1, stopped)
}
