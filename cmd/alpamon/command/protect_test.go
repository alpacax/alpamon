package command

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testURL = "https://alpacon.example.com"

func testConf(url, serverID string) string {
	return "[server]\nurl = " + url + "/\nid = '" + serverID + "'\nkey = old-key\n\n[ssl]\nverify = true\n"
}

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
	require.NoError(t, os.WriteFile(path, []byte(testConf(testURL, serverID)), 0o600))
	return store, &config.Settings{ServerURL: testURL, ConfigPath: path, ID: serverID, Key: "old-key"}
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
		assert.Equal(t, testConf(testURL, before.ID), string(conf))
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

// The first start ends the registration. Before it, register can finish it again.
func TestTheFirstStartEndsTheRegistration(t *testing.T) {
	server, workspace := uuid.NewString(), uuid.NewString()
	store, settings := protectFixture(t, server)
	attempt, err := store.NewRegistration(t.Context())
	require.NoError(t, err)
	attempt, err = store.SealRegistration(t.Context(), attempt.ID, identity.Registration{
		Name: "test", Platform: "debian", Fingerprint: identity.Fingerprint{Version: 1, Platform: "linux"}, WorkspaceID: workspace,
	})
	require.NoError(t, err)
	require.NoError(t, store.BindRegistration(t.Context(), attempt.ID, workspace, server, false))
	_, pending, err := store.PendingRegistration(t.Context(), workspace)
	require.NoError(t, err)
	assert.True(t, pending)
	protected, err := protectInstallation(t.Context(), store, settings)
	require.NoError(t, err)
	assert.True(t, protected)
	_, pending, err = store.PendingRegistration(t.Context(), workspace)
	require.NoError(t, err)
	assert.False(t, pending)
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
			require.NoError(t, store.CommitHandoff(ctx, testURL, source, target))

			// A configuration that cannot be written does not stop the agent.
			writable := settings.ConfigPath
			settings.ConfigPath = filepath.Join(t.TempDir(), "missing")
			protected, err := protectInstallation(ctx, store, settings)
			require.NoError(t, err)
			assert.True(t, protected)
			assert.Equal(t, target, settings.ID)
			assert.True(t, settings.Key == secret)

			// The process ended before it could write the configuration.
			settings.ID, settings.Key, settings.ConfigPath = source, "old-key", writable
			protected, err = protectInstallation(ctx, store, settings)
			require.NoError(t, err)
			assert.True(t, protected)
			assert.Equal(t, target, settings.ID)
			assert.True(t, settings.Key == secret)
			assert.Equal(t, target, config.GlobalSettings.ID)
			saved, err := config.ReadServer(settings.ConfigPath)
			require.NoError(t, err)
			assert.Equal(t, testURL+"/", saved.URL)
			assert.Equal(t, target, saved.ID)
			assert.True(t, saved.Key == secret)
			info, err := os.Stat(settings.ConfigPath)
			require.NoError(t, err)
			if runtime.GOOS != "windows" { // it has no such bits, and the directory limits access
				assert.Zero(t, info.Mode().Perm()&0o077)
			}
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
	require.NoError(t, store.CommitHandoff(ctx, testURL, source, target))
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
				settings = &config.Settings{ServerURL: testURL, ConfigPath: filepath.Join(t.TempDir(), "missing"), ID: source, Key: "old-key"}
				protected, err := protectInstallation(t.Context(), store, settings)
				require.NoError(t, err)
				require.True(t, protected)
				require.Equal(t, target, settings.ID)
				require.True(t, settings.Key == secret)
				admit(t, store, target)
			}
			settings = &config.Settings{ServerURL: testURL, ConfigPath: writable, ID: source, Key: "old-key"}
			_, err := protectInstallation(t.Context(), store, settings)
			require.NoError(t, err)
			saved, err := config.ReadServer(writable)
			require.NoError(t, err)
			assert.Equal(t, target, saved.ID)
			assert.True(t, saved.Key == secret)
		})
	}
}

// A handoff goes only into the configuration that names its source, whatever the
// file holds when the claim is approved or when the agent starts next.
func TestAHandoffMatchesItsConfiguration(t *testing.T) {
	const (
		otherURL = "https://other.example.com"
		saved    = "saved" // the file holds the handoff, and the stored copy is gone
		apart    = "apart" // the file and the stored copy stay, and the agent does not run
		unknown  = "unknown server"
	)
	for _, tc := range []struct {
		replaces       bool // the target is the source itself
		url, id, key   string
		running, start string
	}{
		{false, testURL, "source", "old", saved, saved},
		{false, testURL, "source", "new", saved, saved},
		{false, testURL, "target", "old", apart, apart},
		{false, testURL, "target", "new", saved, saved},
		{false, testURL, "third", "old", apart, unknown},
		{false, testURL, "third", "new", apart, unknown},
		{false, otherURL, "source", "old", apart, apart},
		{false, otherURL, "source", "new", apart, apart},
		{false, otherURL, "target", "old", apart, apart},
		{false, otherURL, "target", "new", apart, apart},
		{false, otherURL, "third", "old", apart, unknown},
		{false, otherURL, "third", "new", apart, unknown},
		{true, testURL, "source", "old", saved, saved},
		{true, testURL, "source", "new", saved, saved},
		{true, testURL, "third", "old", apart, unknown},
		{true, testURL, "third", "new", apart, unknown},
		{true, otherURL, "source", "old", apart, apart},
		{true, otherURL, "source", "new", apart, apart},
		{true, otherURL, "third", "old", apart, unknown},
		{true, otherURL, "third", "new", apart, unknown},
	} {
		for caller, want := range map[string]string{"running": tc.running, "start": tc.start} {
			t.Run(fmt.Sprintf("replaces=%t,%s,%s,%s,%s", tc.replaces, tc.url[len("https://"):], tc.id, tc.key, caller), func(t *testing.T) {
				ids := map[string]string{"source": uuid.NewString(), "target": uuid.NewString(), "third": uuid.NewString()}
				if tc.replaces {
					ids["target"] = ids["source"]
				}
				store, settings := protectFixture(t, ids["source"])
				bindServer(t, store, ids["source"])
				keys := map[string]string{"old": "old-key", "new": handOff(t, store, ids["source"], ids["target"])}
				handoff, found, err := store.PendingHandoff(t.Context(), ids["source"])
				require.NoError(t, err)
				require.True(t, found)
				conf := strings.Replace(testConf(tc.url, ids[tc.id]), "old-key", keys[tc.key], 1)
				require.NoError(t, os.WriteFile(settings.ConfigPath, []byte(conf), 0o600))
				after := config.Settings{ServerURL: testURL, ConfigPath: settings.ConfigPath, ID: ids["target"], Key: keys["new"]}
				if caller == "running" {
					after = *settings // the restart that follows reads the file
					err = adopt(t.Context(), store, *settings, handoff)
				} else {
					settings.ServerURL, settings.ID, settings.Key = tc.url, ids[tc.id], keys[tc.key]
					if want != saved {
						after = *settings
					}
					config.InitSettings(*settings)
					var protected bool
					protected, err = protectInstallation(t.Context(), store, settings)
					assert.Equal(t, want == saved, protected)
					assert.True(t, config.GlobalSettings.ID == after.ID && config.GlobalSettings.Key == after.Key)
				}
				assert.True(t, settings.ServerURL == after.ServerURL && settings.ID == after.ID && settings.Key == after.Key, "settings")
				if want == apart {
					require.Error(t, err)
					assert.Equal(t, utils.ConfigErrorExitCode, startupExitCode(err), "a restart cannot help")
					assert.NotContains(t, err.Error(), keys["new"])
					for _, text := range []string{settings.ConfigPath, "url = " + testURL, "id = " + ids["source"], "start Alpamon again"} {
						assert.ErrorContains(t, err, text)
					}
				} else {
					require.NoError(t, err)
				}

				body, err := os.ReadFile(settings.ConfigPath)
				require.NoError(t, err)
				if want == saved {
					server, err := config.ReadServer(settings.ConfigPath)
					require.NoError(t, err)
					assert.Equal(t, testURL+"/", server.URL)
					assert.Equal(t, ids["target"], server.ID)
					assert.True(t, server.Key == keys["new"])
				} else {
					assert.True(t, conf == string(body), "the file changed")
				}
				stored, found, err := store.PendingHandoff(t.Context(), ids["target"])
				require.NoError(t, err)
				assert.Equal(t, want != saved, found)
				if !found {
					return
				}
				assert.True(t, stored == handoff)

				// The operator puts the file back.
				require.NoError(t, os.WriteFile(settings.ConfigPath, []byte(testConf(testURL, ids["source"])), 0o600))
				settings.ServerURL, settings.ID, settings.Key = testURL, ids["source"], "old-key"
				protected, err := protectInstallation(t.Context(), store, settings)
				require.NoError(t, err)
				assert.True(t, protected)
				assert.Equal(t, ids["target"], settings.ID)
				assert.True(t, settings.Key == keys["new"])
			})
		}
	}
}

// The settings can be older than the file.
func TestAHandoffMatchesItsSettings(t *testing.T) {
	source := uuid.NewString()
	store, settings := protectFixture(t, source)
	bindServer(t, store, source)
	handOff(t, store, source, uuid.NewString())
	settings.ServerURL = "https://other.example.com"
	before := *settings
	for _, path := range []string{settings.ConfigPath, filepath.Join(t.TempDir(), "missing")} {
		settings.ConfigPath = path
		_, err := protectInstallation(t.Context(), store, settings)
		require.Error(t, err)
		assert.Equal(t, utils.ConfigErrorExitCode, startupExitCode(err))
		assert.True(t, settings.ID == before.ID && settings.Key == before.Key)
	}
	_, found, err := store.PendingHandoff(t.Context(), source)
	require.NoError(t, err)
	assert.True(t, found)
}

func TestARestoredConfigurationNeverStartsUnprotected(t *testing.T) {
	source, second, third := uuid.NewString(), uuid.NewString(), uuid.NewString()
	store, settings := protectFixture(t, source)
	bindServer(t, store, source)
	handOff(t, store, source, second)
	for range 2 { // the first start saves the configuration, the second one starts from it
		_, err := protectInstallation(t.Context(), store, settings)
		require.NoError(t, err)
	}
	admit(t, store, second)
	agentlease.Agent = &agentlease.Lease{}
	restored := &config.Settings{ServerURL: "https://alpacon.example.com", ConfigPath: settings.ConfigPath, ID: source, Key: "old-key"}
	_, err := protectInstallation(t.Context(), store, restored)
	require.ErrorIs(t, err, identity.ErrReplaced)
	assert.ErrorContains(t, err, second)
	assert.ErrorContains(t, err, "Put the current file back")
	assert.ErrorContains(t, err, "alpamon register --force --url https://alpacon.example.com --token <token>")
	assert.Equal(t, source, restored.ID)
	assert.Equal(t, utils.ConfigErrorExitCode, startupExitCode(err), "a restart cannot help")
	assert.Equal(t, 1, startupExitCode(errors.New("another failure")))

	// Until the last credential is saved, any older configuration gets it.
	secret := handOff(t, store, second, third)
	for _, old := range []string{source, second} {
		restored = &config.Settings{ServerURL: testURL, ConfigPath: filepath.Join(t.TempDir(), "missing"), ID: old, Key: "old-key"}
		protected, err := protectInstallation(t.Context(), store, restored)
		require.NoError(t, err)
		assert.True(t, protected)
		assert.Equal(t, third, restored.ID)
		assert.True(t, restored.Key == secret)
	}
}

// The configuration is the only place of the credential once it was saved there. A
// newer one that is written to it stays.
func TestASavedCredentialIsNotSavedAgain(t *testing.T) {
	for name, save := range map[string]func(*identity.Store, *config.Settings) error{
		"at the start": func(store *identity.Store, settings *config.Settings) error {
			_, err := protectInstallation(t.Context(), store, settings)
			return err
		},
		"at the handoff": func(store *identity.Store, settings *config.Settings) error {
			handoff, _, err := store.PendingHandoff(t.Context(), settings.ID)
			if err != nil {
				return err
			}
			return adopt(t.Context(), store, *settings, handoff)
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := uuid.NewString()
			store, settings := protectFixture(t, server)
			bindServer(t, store, server)
			secret := handOff(t, store, server, server)
			require.NoError(t, save(store, settings))
			saved, err := config.ReadServer(settings.ConfigPath)
			require.NoError(t, err)
			require.True(t, saved.Key == secret)

			settings = &config.Settings{ServerURL: testURL, ConfigPath: settings.ConfigPath, ID: server, Key: "newer-key"}
			protected, err := protectInstallation(t.Context(), store, settings)
			require.NoError(t, err)
			assert.True(t, protected)
			assert.True(t, settings.Key == "newer-key", "an old credential replaced a newer one")
		})
	}
}

// Without an installation key the configuration alone says which server this is,
// also an older one that a backup or a configuration tool put back.
func TestARestoredConfigurationStartsWithoutAKey(t *testing.T) {
	headers := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Clone()
		if conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil); err == nil {
			_ = conn.Close()
		}
	}))
	t.Cleanup(server.Close)
	first, second := uuid.NewString(), uuid.NewString()
	store, settings := protectFixture(t, first)
	for _, saved := range []struct{ name, id, key string }{
		{"registered", first, "first-key"},
		{"new credential", first, "second-key"},
		{"new server", second, "third-key"},
		{"older server", first, "second-key"},
		{"older credential", first, "first-key"},
	} {
		conf := "[server]\nurl = " + server.URL + "\nid = " + saved.id + "\nkey = " + saved.key + "\n"
		require.NoError(t, os.WriteFile(settings.ConfigPath, []byte(conf), 0o600))
		current := config.LoadConfig([]string{settings.ConfigPath}, "/ws/servers/backhaul/", "/ws/servers/control/")
		require.Equal(t, saved.id, current.ID)
		config.InitSettings(current)
		before := current
		protected, err := protectInstallation(t.Context(), store, &current)
		require.NoError(t, err, saved.name)
		assert.False(t, protected, saved.name)
		assert.Equal(t, before, current, saved.name)
		after, err := os.ReadFile(settings.ConfigPath)
		require.NoError(t, err)
		assert.Equal(t, conf, string(after), "%s: the agent changed the configuration", saved.name)

		client := runner.NewWebsocketClient(nil, nil, nil)
		require.NoError(t, client.Connect(t.Context()), saved.name)
		client.Close()
		header := <-headers
		assert.Equal(t, `id="`+saved.id+`", key="`+saved.key+`"`, header.Get("Authorization"), saved.name)
		for name := range header {
			assert.False(t, strings.HasPrefix(name, "Alpacon-"), "%s: %s was sent", saved.name, name)
		}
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
	agentlease.Agent.Install("", "", "1", agentlease.Now().Add(time.Minute))
	select {
	case <-client.CollectorRestartChan:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing starts the metrics")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMetricsStartAfterAFailedFetch(t *testing.T) {
	for name, protected := range map[string]bool{"protected": true, "unprotected": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				previous := agentlease.Agent
				t.Cleanup(func() { agentlease.Agent = previous })
				agentlease.Agent = &agentlease.Lease{}
				if protected {
					agentlease.Agent.Protect()
					agentlease.Agent.Install("", "", "1", agentlease.Now().Add(time.Hour))
				}
				failures := 3
				session := &scheduler.Session{BaseURL: "http://alpacon.example.com", Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					status := http.StatusOK
					if failures > 0 {
						failures, status = failures-1, http.StatusServiceUnavailable
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("[]")), Request: r}, nil
				})}}
				ctxManager := agent.NewContextManager()
				defer ctxManager.Shutdown()
				client := runner.NewWebsocketClient(nil, nil, nil)
				starts := newCollectorStarts(session, nil, ctxManager, client)
				begin := time.Now()
				running := starts.replace(nil)
				require.Nil(t, running)
				for range 3 {
					select {
					case <-client.CollectorRestartChan:
						running = starts.replace(running)
					case <-time.After(time.Hour):
					}
				}
				if !protected {
					assert.Nil(t, running, "without a key the agent waits for a request, as before")
					assert.Equal(t, 2, failures)
					return
				}
				require.NotNil(t, running, "nothing tried again")
				assert.Greater(t, time.Since(begin), collectorRetryInitial*3)
				same := running
				failures = 1
				assert.Same(t, same, starts.replace(running), "a running collector stays")
				time.Sleep(time.Hour)
				assert.Empty(t, client.CollectorRestartChan)
				running.Stop()
			})
		})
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
	agentlease.Agent.Install("", "", "1", agentlease.Now().Add(time.Minute))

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
