package primary

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/pool"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type startLog struct {
	mu     sync.Mutex
	starts []string
}

func (l *startLog) HasHandler(string) bool { return true }
func (l *startLog) Execute(_ context.Context, _ string, args *common.CommandArgs) (int, string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.starts = append(l.starts, args.CommandID)
	return 0, "", nil
}

// runDaemon runs the command channel of an agent process as the daemon wires it.
func runDaemon(t *testing.T, alpacon *testAlpacon, api, path string, dispatcher runner.CommandDispatcher) (stop func()) {
	t.Helper()
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	client, err := store.Client()
	require.NoError(t, err)
	agentlease.Agent = &agentlease.Lease{}
	agentlease.Agent.Protect()
	config.GlobalSettings = config.Settings{
		ServerURL: api, WSPath: "ws" + strings.TrimPrefix(alpacon.url, "http") + connectPath, ID: testServer, Key: testKey, HTTPThreads: 1,
	}
	contexts, workers := agent.NewContextManager(), pool.NewPool(1, 10)
	session := scheduler.InitSession()
	reporters := scheduler.StartReporters(session, contexts)
	config.GlobalSettings.ServerURL = alpacon.url // the origin of the connection
	daemon := runner.NewWebsocketClient(nil, contexts, workers)
	daemon.SetDispatcher(dispatcher)
	daemon.SetPrimaryLink(New(Config{
		Store: store, Lease: agentlease.Agent, Client: &http.Client{}, ServerURL: alpacon.url, ServerID: testServer, Authorization: testBearer,
		Fingerprint: func(context.Context, []byte, bool) (identity.Fingerprint, error) {
			return identity.Fingerprint{Version: 1, Platform: "linux"}, nil
		},
	}))
	daemon.SetDispatchJournal(db.NewDispatchJournal(client))
	admitted := make(chan struct{}, 8)
	daemon.SetOnAuthenticated(func() { admitted <- struct{}{} })
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		daemon.RunForever(contexts.Root())
	}()
	stop = sync.OnceFunc(func() {
		contexts.Shutdown()
		daemon.Close()
		<-ended
		assert.NoError(t, workers.Shutdown(5*time.Second))
		assert.NoError(t, reporters.Shutdown(5*time.Second))
		assert.NoError(t, store.Close())
	})
	t.Cleanup(stop)
	select {
	case <-admitted:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent was not admitted")
	}
	return stop
}

func TestARepeatIsKnownWhileTheDatabaseCannotBeWritten(t *testing.T) {
	previousLease, previousSettings := agentlease.Agent, config.GlobalSettings
	t.Cleanup(func() { agentlease.Agent, config.GlobalSettings = previousLease, previousSettings })
	answers := make(chan string, 10)
	api := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if answer, found := strings.CutPrefix(r.URL.Path, "/api/events/commands/"); found {
			answers <- answer
		}
	}))
	t.Cleanup(api.Close)
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	send := func(id string) {
		socket := alpacon.current()
		socket.mu.Lock()
		defer socket.mu.Unlock()
		assert.NoError(t, socket.conn.WriteJSON(map[string]any{"query": "command", "command": map[string]any{
			"id": id, "shell": "system", "line": "true", "host_generation": "7", "target_connection_id": socket.connection,
		}}))
	}
	expect := func(want ...string) {
		t.Helper()
		var got []string
		for range want {
			select {
			case answer := <-answers:
				got = append(got, answer)
			case <-time.After(15 * time.Second):
				t.Fatalf("got %v, not %v", got, want)
			}
		}
		assert.ElementsMatch(t, want, got)
	}
	log := &startLog{}
	stop := runDaemon(t, alpacon, api.URL, path, log)
	send("done")
	expect("done/ack/", "done/fin/")
	stop()

	stop = runDaemon(t, alpacon, api.URL, path, log)
	other, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = other.Close() })
	conn, err := other.Conn(t.Context())
	require.NoError(t, err)
	_, err = conn.ExecContext(t.Context(), "BEGIN IMMEDIATE")
	require.NoError(t, err)
	send("done")
	send("new")
	expect("new/ack/", "new/fin/") // it is reported as not started
	_, err = conn.ExecContext(t.Context(), "ROLLBACK")
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	stop()
	assert.Empty(t, answers)
	assert.Equal(t, []string{"done"}, log.starts)
}

func TestACommandStartsOnceOnTheInstallationItIsMeantFor(t *testing.T) {
	previousLease, previousSettings := agentlease.Agent, config.GlobalSettings
	t.Cleanup(func() { agentlease.Agent, config.GlobalSettings = previousLease, previousSettings })
	finished := make(chan string, 10)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, found := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/events/commands/"), "/fin/"); found {
			assert.NotEmpty(t, r.Header.Get(agentlease.LeaseHeader))
			id, _ = url.PathUnescape(id)
			finished <- id
		}
	}))
	t.Cleanup(api.Close)
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	send := func(socket *testSocket, id, generation, connection string) {
		socket.mu.Lock()
		defer socket.mu.Unlock()
		assert.NoError(t, socket.conn.WriteJSON(map[string]any{"query": "command", "command": map[string]any{
			"id": id, "shell": "system", "line": "true", "host_generation": generation, "target_connection_id": connection,
		}}))
	}
	finish := func(want string) {
		t.Helper()
		select {
		case id := <-finished:
			assert.Equal(t, want, id)
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not finish", want)
		}
	}
	log := &startLog{}

	stop := runDaemon(t, alpacon, api.URL, path, log)
	first := alpacon.current()
	send(first, "older generation", "6", first.connection)
	send(first, "first", "7", first.connection)
	send(first, "first", "7", first.connection)
	send(first, "second", "7", first.connection)
	finish("first")
	finish("second")
	stop()

	// A restart, and then a copy of the disk that took the place of the original.
	for _, path := range []string{path, copyInstallation(t, path)} {
		stop = runDaemon(t, alpacon, api.URL, path, log)
		next := alpacon.current()
		send(next, "first", "7", first.connection)
		send(next, "for the last connection", "7", first.connection)
		send(next, "second", "7", next.connection)
		send(next, next.connection, "7", next.connection)
		finish(next.connection)
		stop()
		first = next
	}
	assert.Empty(t, finished)
	log.mu.Lock()
	defer log.mu.Unlock()
	assert.Len(t, log.starts, 4)
}
