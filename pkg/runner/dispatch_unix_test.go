//go:build !windows

package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	connectionA = "aaaaaaaa-0000-4000-8000-000000000001"
	connectionB = "bbbbbbbb-0000-4000-8000-000000000002"
)

// memJournal is a DispatchJournal that outlives the clients that use it, as the
// database outlives the agent process.
type memJournal struct {
	mu       sync.Mutex
	commands map[string]string
	receipts map[string][]byte
	broken   bool // it cannot be written
	blind    bool // a command cannot be looked up
	missing  bool // there is no table
	calls    int
	hold     chan struct{} // while not nil, a write waits for it, whatever its context says
}

func (j *memJournal) use() error {
	j.calls++
	if hold := j.hold; hold != nil {
		j.mu.Unlock()
		<-hold
		j.mu.Lock()
	}
	if j.broken {
		return errors.New("disk full")
	}
	return nil
}

func (j *memJournal) KnowsCommand(commandID string) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.missing {
		return false, fmt.Errorf("%w: no such table", fs.ErrNotExist)
	}
	if j.blind {
		return false, errors.New("disk I/O error")
	}
	_, found := j.commands[commandID]
	return found, nil
}

func (j *memJournal) AcceptCommand(commandID, connectionID string) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.use(); err != nil {
		return false, err
	}
	if _, found := j.commands[commandID]; found {
		return false, nil
	}
	if j.commands == nil {
		j.commands = map[string]string{}
	}
	j.commands[commandID] = connectionID
	return true, nil
}

func (j *memJournal) Receipts() (map[string][]byte, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.use(); err != nil {
		return nil, err
	}
	receipts := map[string][]byte{}
	for id, result := range j.receipts {
		receipts[id] = result
	}
	return receipts, nil
}

func (j *memJournal) SaveReceipt(id string, result []byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.use(); err != nil {
		return err
	}
	if j.receipts == nil {
		j.receipts = map[string][]byte{}
	}
	if _, found := j.receipts[id]; !found {
		j.receipts[id] = result
	}
	return nil
}

func (j *memJournal) breakDown(broken bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.broken = broken
}

func (j *memJournal) has(commandID string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	_, found := j.commands[commandID]
	return found
}

func admitted(lease *agentlease.Lease, connection, generation string) *agentlease.Grant {
	return lease.Install("vector", connection+".secret", generation, agentlease.Now().Add(time.Minute))
}

// meantFor puts a target into frame. A nil value leaves its field out.
func meantFor(t *testing.T, frame []byte, member string, generation, connection any) []byte {
	t.Helper()
	var message map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(frame, &message))
	var body map[string]any
	require.NoError(t, json.Unmarshal(message[member], &body))
	for name, value := range map[string]any{"host_generation": generation, "target_connection_id": connection} {
		if value != nil {
			body[name] = value
		}
	}
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	message[member] = encoded
	frame, err = json.Marshal(message)
	require.NoError(t, err)
	return frame
}

// wrongTargets are the targets that the installation of connectionA, generation 1, refuses.
var wrongTargets = map[string][2]any{
	"no target":             {nil, nil},
	"no generation":         {nil, connectionA},
	"no connection":         {"1", nil},
	"another connection":    {"1", connectionB},
	"an older generation":   {"0", connectionA},
	"a newer generation":    {"2", connectionA},
	"a number":              {1, connectionA},
	"another spelling":      {"01", connectionA},
	"an uppercase UUID":     {"1", strings.ToUpper(connectionA)},
	"an empty connection":   {"1", ""},
	"another installation":  {"2", connectionB},
	"the control socket ID": {"1", "cccccccc-0000-4000-8000-000000000003"},
}

// boundClient is an agent process whose connection was admitted under grant.
type boundClient struct {
	*WebsocketClient
	t       *testing.T
	reports <-chan map[string]any
	mu      sync.Mutex
	paths   []string
}

func newBoundClient(t *testing.T, grant *agentlease.Grant, journal DispatchJournal, dispatcher CommandDispatcher) *boundClient {
	t.Helper()
	reports := make(chan map[string]any, 10)
	client := &boundClient{t: t, reports: reports}
	client.WebsocketClient = commandTestClient(t, dispatcher, reports, func(path string) {
		client.mu.Lock()
		defer client.mu.Unlock()
		if strings.HasPrefix(path, "/api/events/commands/") {
			client.paths = append(client.paths, path)
		}
	})
	client.start(grant, journal, dispatcher)
	return client
}

// start replaces the agent process with a new one.
func (c *boundClient) start(grant *agentlease.Grant, journal DispatchJournal, dispatcher CommandDispatcher) {
	c.WebsocketClient = &WebsocketClient{
		pool: c.pool, ctxManager: c.ctxManager, dispatcher: dispatcher, deliveredUnder: grant,
		workSessions: newTestRegistry(&fakeControlServer{}),
	}
	if journal != nil {
		c.SetDispatchJournal(journal)
	}
}

func (c *boundClient) command(id string, generation, connection any) {
	c.t.Helper()
	frame := []byte(`{"query":"command","command":{"id":"` + id + `","shell":"system","line":"ignored"}}`)
	assert.Equal(c.t, outcomeContinue, c.commandRequestHandler(meantFor(c.t, frame, "command", generation, connection)))
}

// sent returns the requests so far, after a command that passes through the same
// worker and reporter has finished.
func (c *boundClient) sent() []string {
	c.t.Helper()
	time.Sleep(50 * time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string{}, c.paths...)
}

func TestACommandIsTakenOnlyWhenItIsMeantForThisConnection(t *testing.T) {
	grant := admitted(useLease(t, true), connectionA, "1")
	journal, dispatcher := &memJournal{}, &cancelTestDispatcher{}
	client := newBoundClient(t, grant, journal, dispatcher)
	calls := journal.calls
	for name, target := range wrongTargets {
		client.command("wrong", target[0], target[1])
		cancelled := meantFor(t, []byte(`{"query":"cancel","command":{"id":"right"}}`), "command", target[0], target[1])
		client.commandRequestHandler(cancelled)
		assert.Equal(t, calls, journal.calls, "%s reached the journal", name)
	}
	assert.Empty(t, client.sent(), "a refused message must not touch the record of the command")
	assert.Zero(t, dispatcher.calls.Load())

	client.command("right", "1", connectionA)
	report := receiveCancelReport(t, client.reports)
	assert.Equal(t, true, report["success"], "a cancel meant for another connection must not count")
	assert.ElementsMatch(t, []string{"/api/events/commands/right/ack/", "/api/events/commands/right/fin/"}, client.sent())

	client.commandRequestHandler(meantFor(t, []byte(`{"query":"cancel","command":{"id":"next"}}`), "command", "1", connectionA))
	client.command("next", "1", connectionA)
	assert.Equal(t, true, receiveCancelReport(t, client.reports)["cancelled"])
}

func TestAnUnprotectedAgentTakesOnlyCommandsWithoutATarget(t *testing.T) {
	useLease(t, false)
	journal, dispatcher := &memJournal{}, &cancelTestDispatcher{}
	client := newBoundClient(t, nil, nil, dispatcher)
	for name, target := range wrongTargets {
		if name != "no target" {
			client.command("target", target[0], target[1])
		}
	}
	client.command("target", "1", connectionA)
	assert.Empty(t, client.sent())
	assert.Zero(t, dispatcher.calls.Load())

	// A repeat runs again and nothing is recorded, as before.
	for range 2 {
		client.command("plain", nil, nil)
		assert.Equal(t, true, receiveCancelReport(t, client.reports)["success"])
	}
	assert.EqualValues(t, 2, dispatcher.calls.Load())
	assert.Zero(t, journal.calls)
	assert.Nil(t, client.workSessions.receipts)
}

func TestACommandStartsOnce(t *testing.T) {
	lease := useLease(t, true)
	grant := admitted(lease, connectionA, "1")
	journal := &memJournal{}
	dispatcher := &cancelTestDispatcher{started: make(chan struct{}), block: true}
	client := newBoundClient(t, grant, journal, dispatcher)
	client.command("once", "1", connectionA)
	receive(t, dispatcher.started, "the start")
	client.command("once", "1", connectionA)
	// A repeat that would be refused must not end the record of the running command either.
	client.commandRequestHandler(meantFor(t, []byte(`{"query":"command","nonce":"x","command":{"id":"once","shell":"system","line":"other"}}`),
		"command", "1", connectionA))
	journal.breakDown(true)
	client.command("once", "1", connectionA)
	journal.breakDown(false)
	assert.Equal(t, []string{"/api/events/commands/once/ack/"}, client.sent())

	client.commandRequestHandler(meantFor(t, []byte(`{"query":"cancel","command":{"id":"once"}}`), "command", "1", connectionA))
	assert.Equal(t, true, receiveCancelReport(t, client.reports)["cancelled"])
	client.command("once", "1", connectionA)

	// The next process of the agent reads the same journal.
	restarted := &cancelTestDispatcher{}
	client.start(admitted(lease, connectionB, "1"), journal, restarted)
	client.command("once", "1", connectionA)
	client.command("once", "1", connectionB) // even if the server gave the command to the new connection
	assert.Zero(t, restarted.calls.Load())
	assert.EqualValues(t, 1, dispatcher.calls.Load())
	assert.Equal(t, []string{"/api/events/commands/once/ack/", "/api/events/commands/once/fin/"}, client.sent())
}

type funcDispatcher func(ctx context.Context) error

func (d funcDispatcher) HasHandler(string) bool { return true }
func (d funcDispatcher) Execute(ctx context.Context, _ string, _ *common.CommandArgs) (int, string, error) {
	if err := d(ctx); err != nil {
		return 1, err.Error(), err
	}
	return 0, "", nil
}

func TestACommandIsRecordedBeforeAnythingHappens(t *testing.T) {
	grant := admitted(useLease(t, true), connectionA, "1")
	journal := &memJournal{}
	client := newBoundClient(t, grant, journal, funcDispatcher(func(context.Context) error {
		if !journal.has("recorded") {
			return errors.New("started without a record")
		}
		return nil
	}))
	client.command("recorded", "1", connectionA)
	assert.Equal(t, true, receiveCancelReport(t, client.reports)["success"])
}

func TestNothingStartsWithoutARecord(t *testing.T) {
	grant := admitted(useLease(t, true), connectionA, "1")
	journal, dispatcher := &memJournal{}, &cancelTestDispatcher{}
	client := newBoundClient(t, grant, journal, dispatcher)
	journal.breakDown(true)
	client.command("lost", "1", connectionA)
	report := receiveCancelReport(t, client.reports)
	assert.Equal(t, false, report["success"])
	assert.Contains(t, report["result"], "not started")

	// The server has the failure, so the command must not run later.
	journal.breakDown(false)
	client.command("lost", "1", connectionA)
	client.command("", "1", connectionA)
	assert.Equal(t, []string{"/api/events/commands/lost/ack/", "/api/events/commands/lost/fin/"}, client.sent())
	assert.Zero(t, dispatcher.calls.Load())

	// Without a look at the journal, the agent cannot rule out an earlier result.
	var logged bytes.Buffer
	previous := log.Logger
	t.Cleanup(func() { log.Logger = previous })
	log.Logger = zerolog.New(zerolog.SyncWriter(&logged)).Level(zerolog.ErrorLevel)
	answered := client.sent()
	journal.blind = true
	client.command("unknown", "1", connectionA)
	assert.Contains(t, logged.String(), "gets no answer", "the log is the only trace")
	assert.Contains(t, logged.String(), `"command_id":"unknown"`)
	client.start(grant, nil, dispatcher)
	client.command("none", "1", connectionA)
	assert.Equal(t, answered, client.sent())
	assert.Zero(t, dispatcher.calls.Load())
}

func TestAnAgentWithoutACommandRecordSaysSo(t *testing.T) {
	var logged bytes.Buffer
	previous := log.Logger
	t.Cleanup(func() { log.Logger = previous })
	log.Logger = zerolog.New(zerolog.SyncWriter(&logged)).Level(zerolog.ErrorLevel)

	grant := admitted(useLease(t, true), connectionA, "1")
	journal, dispatcher := &memJournal{missing: true}, &cancelTestDispatcher{}
	client := newBoundClient(t, grant, journal, dispatcher)
	assert.Contains(t, logged.String(), "restart Alpamon", "the log names the next step before any command arrives")

	client.command("first", "1", connectionA)
	report := receiveCancelReport(t, client.reports)
	assert.Equal(t, false, report["success"])
	assert.Contains(t, report["result"], "no command record, not started")
	client.command("first", "1", connectionA)
	assert.Equal(t, []string{"/api/events/commands/first/ack/", "/api/events/commands/first/fin/"}, client.sent())

	// Too many refusals must not bring the silence back.
	for i := range cancelledCommandLimit {
		client.rememberRefused(strconv.Itoa(i))
	}
	client.command("last", "1", connectionA)
	assert.Contains(t, receiveCancelReport(t, client.reports)["result"], "no command record")
	assert.Zero(t, dispatcher.calls.Load())
}

func TestAnAcceptedCommandDoesNotStartAfterARestart(t *testing.T) {
	lease := useLease(t, true)
	journal, dispatcher := &memJournal{}, &cancelTestDispatcher{}
	client := newBoundClient(t, admitted(lease, connectionA, "1"), journal, dispatcher)
	release := make(chan struct{})
	require.NoError(t, client.pool.Submit(t.Context(), func() error { <-release; return nil }))
	client.command("waiting", "1", connectionA)
	require.True(t, journal.has("waiting"))

	// The process ends here, and another one starts.
	client.start(admitted(lease, connectionB, "1"), journal, dispatcher)
	client.command("waiting", "1", connectionB)
	assert.Equal(t, []string{"/api/events/commands/waiting/ack/"}, client.sent(), "the agent does not know what happened, so it reports nothing")

	close(release) // the old process, had it lived on, finds that its connection ended
	assert.Equal(t, false, receiveCancelReport(t, client.reports)["success"])
	assert.Zero(t, dispatcher.calls.Load())
}

func TestACopyOfTheFilesTakesNothingMeantForTheOriginal(t *testing.T) {
	lease := useLease(t, true)
	journal, dispatcher := &memJournal{}, &cancelTestDispatcher{}
	control := &countingControl{}
	server := &fakeControlServer{}
	for name, own := range map[string][2]string{
		"a clone":                     {"1", connectionB},
		"a replaced installation":     {"1", connectionA},
		"the one that replaced it":    {"3", connectionB},
		"a clone that connects again": {"1", "cccccccc-0000-4000-8000-000000000003"},
	} {
		t.Run(name, func(t *testing.T) {
			grant := admitted(lease, own[1], own[0])
			client := newBoundClient(t, grant, journal, dispatcher)
			registry := newTestRegistry(server)
			registry.processes = control
			registry.useJournal(journal)
			socket := &ControlClient{workSessions: registry}
			socket.grant.Store(grant)
			client.command("original", "2", connectionA)
			for _, frame := range [][]byte{pauseFrame(t, 1), stopFrame(t, 1), resumeFrame(t, 2), endFrame(t, 3)} {
				socket.HandleMessage(meantFor(t, frame, "data", "2", connectionA))
			}
			assert.Empty(t, client.sent())
		})
	}
	assert.Zero(t, dispatcher.calls.Load())
	assert.Zero(t, server.resultCount(), "only the original may confirm")
	assert.Zero(t, control.total())
	assert.Empty(t, journal.commands)
	assert.Empty(t, journal.receipts)
}

func TestTheGrantIsCheckedRightBeforeTheStart(t *testing.T) {
	lease := useLease(t, true)
	t.Run("before the handler", func(t *testing.T) {
		grant := admitted(lease, connectionA, "1")
		dispatcher := &cancelTestDispatcher{}
		runner := NewCommandRunner(nil, nil, governedCommand(0), protocol.CommandData{}, dispatcher)
		runner.grant = grant
		runner.workSessions = newWorkSessionRegistry(func(context.Context, string) (WorkSessionSnapshot, error) {
			grant.End() // while the command waited for the session
			return WorkSessionSnapshot{State: workSessionActive, ExpiresAt: time.Now().Add(time.Hour)}, nil
		}, nil)
		runner.workSessions.now = func() time.Time { return wsNow }
		require.NoError(t, runner.Run(t.Context()))
		assert.Zero(t, dispatcher.calls.Load())
	})
	t.Run("before the process", func(t *testing.T) {
		grant := admitted(lease, connectionA, "1")
		started := false
		client := newBoundClient(t, grant, &memJournal{}, funcDispatcher(func(ctx context.Context) error {
			admitted(lease, connectionB, "1") // the agent reconnected while the handler prepared the process
			release, err := common.ProcessStartGuardFromContext(ctx)()
			if err == nil {
				release()
				started = true
			}
			return err
		}))
		client.command("prepared", "1", connectionA)
		assert.Equal(t, false, receiveCancelReport(t, client.reports)["success"])
		assert.False(t, started)
	})
	t.Run("while the process is prepared", func(t *testing.T) {
		grant := admitted(lease, connectionA, "1")
		client := newBoundClient(t, grant, &memJournal{}, funcDispatcher(func(ctx context.Context) error {
			guard, check := common.ProcessStartGuardFromContext(ctx), common.ProcessLaunchCheckFromContext(ctx)
			release, err := guard()
			require.NoError(t, err)
			require.NotNil(t, check)
			admitted(lease, connectionB, "1")
			for range 2 { // a second attempt without the process group
				assert.ErrorIs(t, check(), errGrantEnded)
			}
			release()
			_, err = guard()
			assert.ErrorIs(t, err, errGrantEnded, "the next process of the line")
			return err
		}))
		client.command("preparing", "1", connectionA)
		assert.Equal(t, false, receiveCancelReport(t, client.reports)["success"])
	})
	t.Run("after a process that could not start", func(t *testing.T) {
		grant := admitted(lease, connectionA, "1")
		client := newBoundClient(t, grant, &memJournal{}, funcDispatcher(func(ctx context.Context) error {
			guard, check := common.ProcessStartGuardFromContext(ctx), common.ProcessLaunchCheckFromContext(ctx)
			release, err := guard()
			require.NoError(t, err)
			require.NoError(t, check())
			release() // its program does not exist
			admitted(lease, connectionB, "1")
			_, err = guard()
			assert.ErrorIs(t, err, errGrantEnded)
			return err
		}))
		client.command("missing", "1", connectionA)
		assert.Equal(t, false, receiveCancelReport(t, client.reports)["success"])
	})
	t.Run("not between the processes of a started command", func(t *testing.T) {
		grant := admitted(lease, connectionA, "1")
		client := newBoundClient(t, grant, &memJournal{}, funcDispatcher(func(ctx context.Context) error {
			guard := common.ProcessStartGuardFromContext(ctx)
			release, err := guard()
			if err != nil {
				return err
			}
			agentlease.Started(ctx) // as the executor does once the process runs
			release()
			admitted(lease, connectionB, "1")
			release, err = guard()
			if err != nil {
				return err
			}
			defer release()
			if check := common.ProcessLaunchCheckFromContext(ctx); check != nil {
				err = check()
			}
			return err
		}))
		client.command("two steps", "1", connectionA)
		assert.Equal(t, true, receiveCancelReport(t, client.reports)["success"])
	})
}

// countingControl counts process actions and can hold each one.
type countingControl struct {
	mu                     sync.Mutex
	stops, continues, ends int
	entered, release       chan struct{}
}

func (c *countingControl) act(count *int) (ProcessEffect, error) {
	c.mu.Lock()
	*count++
	entered, release := c.entered, c.release
	c.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
		<-release
	}
	return ProcessEffect{AffectedTrees: 2}, nil
}

func (c *countingControl) Stop(string, OwnedWork) (ProcessEffect, error) { return c.act(&c.stops) }
func (c *countingControl) Continue(string, OwnedWork) (ProcessEffect, error) {
	return c.act(&c.continues)
}
func (c *countingControl) End(string, OwnedWork) (ProcessEffect, error) { return c.act(&c.ends) }

func (c *countingControl) total() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stops + c.continues + c.ends
}

func endFrame(t *testing.T, revision uint64) []byte {
	return controlFrame(t, "work_session_end", revision, workSessionEnded, "human_end")
}

// boundControl is a control socket of an agent process that uses journal.
func boundControl(grant *agentlease.Grant, server *fakeControlServer, journal DispatchJournal) (*ControlClient, *countingControl) {
	registry := newTestRegistry(server)
	registry.serverID = "server-1"
	control := &countingControl{}
	registry.processes = control
	registry.useJournal(journal)
	socket := &ControlClient{workSessions: registry}
	socket.grant.Store(grant)
	return socket, control
}

// waitUntilSaved waits for the background writer, before the agent process ends.
func waitUntilSaved(t *testing.T, registry *WorkSessionRegistry) {
	t.Helper()
	require.Eventually(t, func() bool {
		registry.mu.Lock()
		defer registry.mu.Unlock()
		return len(registry.unsaved) == 0
	}, 5*time.Second, time.Millisecond)
}

func TestAControlIsTakenOnlyWhenItIsMeantForThisConnection(t *testing.T) {
	previous := authManager
	t.Cleanup(func() { authManager = previous })
	authManager = newTestAuthManager()
	request := SudoApprovalRequest{RequestID: "sudo", Username: "alice", PID: 1, SessionID: "session"}
	client := registerPipeRequest(authManager, request)
	verdict := []byte(`{"query":"control","data":{"type":"sudo_approval_response","request_id":"sudo","username":"alice","session_id":"session","approved":true}}`)

	server := &fakeControlServer{}
	grant := admitted(useLease(t, true), connectionA, "1")
	socket, control := boundControl(grant, server, &memJournal{})
	frames := [][]byte{pauseFrame(t, 1), stopFrame(t, 1), resumeFrame(t, 2), endFrame(t, 3), verdict}
	for name, target := range wrongTargets {
		for _, frame := range frames {
			socket.HandleMessage(meantFor(t, frame, "data", target[0], target[1]))
		}
		assert.Zero(t, server.resultCount(), name)
		assert.Empty(t, socket.workSessions.sessions, name)
	}
	assert.Zero(t, control.total())
	assert.NotNil(t, registeredRequest(authManager, "sudo"), "a verdict for another connection must not answer the request")

	unprotected := &ControlClient{workSessions: newTestRegistry(server)}
	agentlease.Agent = &agentlease.Lease{}
	for _, frame := range frames {
		unprotected.HandleMessage(meantFor(t, frame, "data", "1", connectionA))
	}
	assert.Zero(t, server.resultCount())
	assert.NotNil(t, registeredRequest(authManager, "sudo"))

	go socket.HandleMessage(meantFor(t, verdict, "data", "1", connectionA))
	assert.True(t, expectSingleResponse(t, client).Approved)

	grant.End()
	socket.HandleMessage(meantFor(t, pauseFrame(t, 1), "data", "1", connectionA))
	assert.Zero(t, server.resultCount(), "the server sends it again to the next connection")
}

// TestTheSameStopThroughTwoControlConnections: the gateway may write one Stop to a
// control connection and, when that is replaced, to its successor as well.
func TestTheSameStopThroughTwoControlConnections(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restart func(socket *ControlClient, first, second *websocket.Conn) // the reconnect, between the two frames
	}{
		{"both before the first has finished", func(*ControlClient, *websocket.Conn, *websocket.Conn) {}},
		{"the connection was replaced", func(socket *ControlClient, _, second *websocket.Conn) {
			socket.mu.Lock()
			defer socket.mu.Unlock()
			socket.workSessions.invalidateAll() // as Connect does
			socket.Conn = second
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &fakeControlServer{}
				server.set(workSessionPaused, 1)
				journal := &memJournal{}
				socket, control := boundControl(admitted(useLease(t, true), connectionA, "1"), server, journal)
				socket.HandleMessage(meantFor(t, pauseFrame(t, 1), "data", "1", connectionA))
				require.Equal(t, 1, server.resultCount())

				control.entered, control.release = make(chan struct{}, 2), make(chan struct{})
				first, second := &websocket.Conn{}, &websocket.Conn{}
				socket.Conn = first
				stop := meantFor(t, stopFrame(t, 1), "data", "1", connectionA)
				socket.dispatchConnectionMessage(first, stop)
				<-control.entered
				tc.restart(socket, first, second)
				var frames sync.WaitGroup
				for _, conn := range []*websocket.Conn{first, second, second} {
					frames.Go(func() { socket.dispatchConnectionMessage(conn, stop) })
				}
				frames.Wait()
				synctest.Wait()
				close(control.release)
				synctest.Wait()

				assert.Equal(t, 1, control.stops, "one Stop, one effect")
				require.GreaterOrEqual(t, server.resultCount(), 3, "every copy that was read gets the result")
				for _, result := range server.results[1:] {
					assert.Equal(t, server.results[1], result)
					assert.Equal(t, stopActionID, result.ActionID)
					assert.Equal(t, controlResultConfirmed, result.Result)
				}
				assert.Len(t, journal.receipts, 2)
			})
		})
	}
}

// TestAnOlderPauseAfterANewerResume: a Pause that the gateway sent late must not
// fence the session again.
func TestAnOlderPauseAfterANewerResume(t *testing.T) {
	lease := useLease(t, true)
	for name, tc := range map[string]struct {
		pausedBefore bool // the Pause was applied before the Resume, and this is a copy of it
		restart      bool // the agent restarted after the Resume
		results      int
	}{
		"never applied":                  {results: 1},
		"a copy":                         {pausedBefore: true, results: 3},
		"never applied, after a restart": {restart: true, results: 1},
		"a copy, after a restart":        {pausedBefore: true, restart: true, results: 3},
	} {
		t.Run(name, func(t *testing.T) {
			server := &fakeControlServer{}
			journal := &memJournal{}
			socket, control := boundControl(admitted(lease, connectionA, "1"), server, journal)
			if tc.pausedBefore {
				socket.HandleMessage(meantFor(t, pauseFrame(t, 1), "data", "1", connectionA))
			}
			socket.HandleMessage(meantFor(t, resumeFrame(t, 2), "data", "1", connectionA))
			effects := control.total()
			connection := connectionA
			if tc.restart {
				connection = connectionB
				waitUntilSaved(t, socket.workSessions)
				socket, control = boundControl(admitted(lease, connectionB, "1"), server, journal)
				effects = 0
				server.set(workSessionActive, 2)
			}
			socket.HandleMessage(meantFor(t, pauseFrame(t, 1), "data", "1", connection))

			assert.Equal(t, effects, control.total())
			assert.Equal(t, tc.results, server.resultCount())
			if tc.pausedBefore {
				assert.Equal(t, server.results[0], server.lastResult(t), "a copy gets the first result")
			}
			if tracked := socket.workSessions.sessions[wsID]; tracked != nil {
				assert.Equal(t, workSessionActive, tracked.state)
				assert.EqualValues(t, 2, tracked.revision)
			} else {
				assert.True(t, tc.restart)
			}
			finish, err := socket.workSessions.admit(t.Context(), attribution(2), "after")
			require.NoError(t, err, "the session is still active")
			finish()
		})
	}
}

func TestARepeatedControlGetsTheRecordedResult(t *testing.T) {
	lease := useLease(t, true)
	for name, tc := range map[string]struct {
		before [][]byte
		frame  []byte
	}{
		"pause":  {nil, pauseFrame(t, 1)},
		"stop":   {[][]byte{pauseFrame(t, 1)}, stopFrame(t, 1)},
		"resume": {[][]byte{pauseFrame(t, 1)}, resumeFrame(t, 2)},
		"end":    {[][]byte{pauseFrame(t, 1)}, endFrame(t, 2)},
	} {
		t.Run(name, func(t *testing.T) {
			server := &fakeControlServer{}
			journal := &memJournal{}
			socket, control := boundControl(admitted(lease, connectionA, "1"), server, journal)
			for _, frame := range append(tc.before, tc.frame) {
				socket.HandleMessage(meantFor(t, frame, "data", "1", connectionA))
			}
			first, effects := server.lastResult(t), control.total()
			require.Equal(t, controlResultConfirmed, first.Result)

			// The server retries on the connection that is current by then.
			socket.grant.Store(admitted(lease, connectionB, "1"))
			socket.workSessions.invalidateAll()
			count := server.resultCount()
			socket.HandleMessage(meantFor(t, tc.frame, "data", "1", connectionB))
			assert.Equal(t, count+1, server.resultCount())
			assert.Equal(t, first, server.lastResult(t))
			assert.Equal(t, effects, control.total())

			waitUntilSaved(t, socket.workSessions)
			restarted, control := boundControl(socket.grant.Load(), server, journal)
			restarted.HandleMessage(meantFor(t, tc.frame, "data", "1", connectionB))
			assert.Equal(t, count+2, server.resultCount())
			assert.Equal(t, first, server.lastResult(t))
			assert.Zero(t, control.total())

			// The journal of a copied disk says nothing about another installation.
			other, control := boundControl(admitted(lease, connectionA, "2"), server, journal)
			other.workSessions.serverID = "server-2"
			for _, frame := range append(tc.before, tc.frame) {
				other.HandleMessage(meantFor(t, frame, "data", "2", connectionA))
			}
			assert.Equal(t, effects, control.total(), "a new installation applies the control itself")
		})
	}
}

func TestAnotherControlUnderARecordedIDIsAConflict(t *testing.T) {
	lease := useLease(t, true)
	server := &fakeControlServer{}
	socket, control := boundControl(admitted(lease, connectionA, "1"), server, &memJournal{})
	send := func(frame []byte) WorkSessionControlResult {
		socket.HandleMessage(meantFor(t, frame, "data", "1", connectionA))
		return server.lastResult(t)
	}
	send(pauseFrame(t, 1))
	require.Equal(t, controlResultConfirmed, send(stopFrame(t, 1)).Result)
	send(resumeFrame(t, 2))
	send(pauseFrame(t, 3))
	effects := control.total()
	result := send(stopFrame(t, 3))
	assert.Equal(t, "conflict", result.Error)
	assert.Equal(t, controlResultFailed, result.Result)
	assert.Equal(t, "conflict", send(resumeFrame(t, 3)).Error)
	assert.Equal(t, effects, control.total())
	assert.False(t, socket.workSessions.sessions[wsID].known, "nothing starts until the server is read")
}

func TestSafetyActionsDoNotNeedTheJournal(t *testing.T) {
	server := &fakeControlServer{}
	journal := &memJournal{broken: true}
	socket, control := boundControl(admitted(useLease(t, true), connectionA, "1"), server, journal)
	for _, frame := range [][]byte{pauseFrame(t, 1), stopFrame(t, 1), endFrame(t, 2)} {
		socket.HandleMessage(meantFor(t, frame, "data", "1", connectionA))
		first := server.lastResult(t)
		assert.Equal(t, controlResultConfirmed, first.Result)
		effects := control.total()
		socket.HandleMessage(meantFor(t, frame, "data", "1", connectionA))
		assert.Equal(t, first, server.lastResult(t))
		assert.Equal(t, effects, control.total(), "memory still knows the repeat")
	}
	assert.Equal(t, 1, control.stops)
	assert.Equal(t, 1, control.ends)
}

func TestTwoCopiesOfAResumeContinueOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeControlServer{}
		socket, control := boundControl(admitted(useLease(t, true), connectionA, "1"), server, &memJournal{})
		socket.HandleMessage(meantFor(t, pauseFrame(t, 1), "data", "1", connectionA))
		control.entered, control.release = make(chan struct{}, 2), make(chan struct{})
		conn := &websocket.Conn{}
		socket.Conn = conn
		resume := meantFor(t, resumeFrame(t, 2), "data", "1", connectionA)
		socket.dispatchConnectionMessage(conn, resume)
		<-control.entered
		socket.dispatchConnectionMessage(conn, resume)
		close(control.release)
		synctest.Wait()
		assert.Equal(t, 1, control.continues)
		require.Equal(t, 3, server.resultCount())
		assert.Equal(t, server.results[1], server.results[2])
	})
}

func TestAProtectedAgentEndsProcessesOnlyWhenTold(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"state":"ended","revision":"4","expires_at":"2026-11-18T10:00:00Z"}`))
	}))
	t.Cleanup(api.Close)
	session := &scheduler.Session{BaseURL: api.URL, Client: api.Client()}
	for _, protected := range []bool{false, true} {
		admitted(useLease(t, protected), connectionA, "1")
		snapshot, err := readWorkSessionControlState(t.Context(), session, wsID)
		require.NoError(t, err)
		assert.Equal(t, !protected, snapshot.endsProcesses())
	}
}

func TestASlowJournalDelaysNoControl(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeControlServer{}
		lease := useLease(t, true)
		journal := &memJournal{}
		socket, control := boundControl(admitted(lease, connectionA, "1"), server, journal)
		hold := make(chan struct{})
		journal.hold = hold
		start := time.Now()
		frames := [][]byte{pauseFrame(t, 1), stopFrame(t, 1), endFrame(t, 2)}
		for _, frame := range frames {
			socket.HandleMessage(meantFor(t, frame, "data", "1", connectionA))
			first, effects := server.lastResult(t), control.total()
			assert.Equal(t, controlResultConfirmed, first.Result)
			socket.HandleMessage(meantFor(t, frame, "data", "1", connectionA))
			assert.Equal(t, first, server.lastResult(t))
			assert.Equal(t, effects, control.total(), "memory answers the repeat")
		}
		assert.Zero(t, time.Since(start))
		synctest.Wait()
		assert.Equal(t, 1, journal.calls-1, "one write at a time")

		// The agent ends before anything was saved, so the End counts again.
		restarted, again := boundControl(admitted(lease, connectionB, "1"), server, &memJournal{})
		restarted.HandleMessage(meantFor(t, frames[2], "data", "1", connectionB))
		assert.Equal(t, 1, again.ends)

		close(hold)
		synctest.Wait()
		assert.Len(t, journal.receipts, len(frames))
	})
}

func TestLateReceiptsStillAnswerARepeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, lease, journal := &fakeControlServer{}, useLease(t, true), &memJournal{}
		before, _ := boundControl(admitted(lease, connectionA, "1"), server, journal)
		pause, stop := meantFor(t, pauseFrame(t, 1), "data", "1", connectionA), meantFor(t, stopFrame(t, 1), "data", "1", connectionA)
		before.HandleMessage(pause)
		before.HandleMessage(stop)
		synctest.Wait()
		require.Len(t, journal.receipts, 2)
		for id, raw := range journal.receipts { // so that a new result differs
			var saved WorkSessionControlResult
			require.NoError(t, json.Unmarshal(raw, &saved))
			saved.ObservedAt = "earlier"
			journal.receipts[id], _ = json.Marshal(saved)
		}

		journal.hold = make(chan struct{})
		start := time.Now()
		socket, control := boundControl(admitted(lease, connectionA, "1"), server, journal)
		assert.Equal(t, journalWait, time.Since(start), "the start goes on without the journal")
		socket.HandleMessage(pause)
		assert.Equal(t, journalWait, time.Since(start), "a control does not wait")
		paused, effects := server.lastResult(t), control.total()

		close(journal.hold)
		synctest.Wait()
		results := server.resultCount()
		socket.HandleMessage(stop)
		assert.Equal(t, "earlier", server.lastResult(t).ObservedAt, "the saved result")
		socket.HandleMessage(pause)
		assert.Equal(t, paused, server.lastResult(t), "a newer result stays")
		assert.Equal(t, results+2, server.resultCount())
		assert.Equal(t, effects, control.total())
	})
}

func TestARefusedCommandIsAnsweredOnlyWhileItCanBeRemembered(t *testing.T) {
	journal := &memJournal{broken: true}
	client := &WebsocketClient{deliveredUnder: admitted(useLease(t, true), connectionA, "1"), journal: journal, unrecorded: map[string]struct{}{}}
	for i := range cancelledCommandLimit - 1 {
		client.unrecorded[strconv.Itoa(i)] = struct{}{}
	}
	ignore, err := client.acceptCommand("last")
	assert.False(t, ignore)
	require.ErrorContains(t, err, "not started")
	for _, id := range []string{"last", "one more"} {
		ignore, err = client.acceptCommand(id)
		assert.True(t, ignore, id)
		assert.NoError(t, err)
	}
	assert.Len(t, client.unrecorded, cancelledCommandLimit)
}

func TestASlowJournalHoldsBackOneCommand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		journal := &memJournal{hold: make(chan struct{})}
		grant := admitted(useLease(t, true), connectionA, "1")
		client := &WebsocketClient{deliveredUnder: grant, journal: journal}
		take := func(id string) (ignore bool, waited time.Duration, err error) {
			start := time.Now()
			ignore, err = client.acceptCommand(id)
			return ignore, time.Since(start), err
		}
		for i, id := range []string{"first", "second", "third"} { // and the cancels behind them
			ignore, waited, err := take(id)
			assert.False(t, ignore, id)
			assert.ErrorContains(t, err, "not started", id)
			assert.Equal(t, i == 0, waited > 0, "%s waited %s", id, waited)
			assert.LessOrEqual(t, waited, journalWait)
		}
		close(journal.hold)
		synctest.Wait()
		for _, id := range []string{"first", "second", "third"} {
			ignore, _, err := take(id)
			assert.True(t, ignore, "%s was refused, so it must not start later", id)
			assert.NoError(t, err)
		}
		ignore, _, err := take("next")
		assert.False(t, ignore)
		assert.NoError(t, err)

		calls := journal.calls
		grant.End()
		ignore, _, err = take("late")
		assert.False(t, ignore)
		assert.ErrorIs(t, err, errGrantEnded)
		assert.Equal(t, calls, journal.calls, "nothing is written for a connection that ended")
	})
}

func TestAnOversizedCommandIDIsIgnored(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Logger
	t.Cleanup(func() { log.Logger = previous })
	lease := useLease(t, true)
	journal, dispatcher := &memJournal{}, &cancelTestDispatcher{}
	client := newBoundClient(t, admitted(lease, connectionA, "1"), journal, dispatcher)
	log.Logger = zerolog.New(&logs)
	client.command(strings.Repeat("x", maxCommandID+1), "1", connectionA)
	client.command(strings.Repeat("y", 1<<20), "1", connectionA)
	client.command(strings.Repeat("z", 1<<20), "1", connectionB)
	assert.Empty(t, client.sent())
	log.Logger = previous
	assert.Contains(t, logs.String(), "yyy")
	assert.Contains(t, logs.String(), "zzz")
	assert.Less(t, logs.Len(), 4<<10)
	assert.Empty(t, journal.commands)

	client.command(strings.Repeat("x", maxCommandID), "1", connectionA)
	assert.Equal(t, true, receiveCancelReport(t, client.reports)["success"])

	useLease(t, false)
	client.start(nil, nil, dispatcher)
	client.command(strings.Repeat("x", maxCommandID+1), nil, nil)
	assert.Equal(t, true, receiveCancelReport(t, client.reports)["success"], "as before without protection")
}

func TestAnOversizedControlIDIsIgnored(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Logger
	t.Cleanup(func() { log.Logger = previous })
	log.Logger = zerolog.New(&logs)
	lease := useLease(t, true)
	server, journal := &fakeControlServer{}, &memJournal{}
	socket, control := boundControl(admitted(lease, connectionA, "1"), server, journal)
	with := func(frame []byte, field, value string) []byte {
		var message struct {
			Query string         `json:"query"`
			Data  map[string]any `json:"data"`
		}
		require.NoError(t, json.Unmarshal(frame, &message))
		message.Data[field] = value
		frame, err := json.Marshal(message)
		require.NoError(t, err)
		return frame
	}
	long := strings.Repeat("x", maxCommandID+1)
	oversized := [][]byte{
		with(pauseFrame(t, 1), "transition_id", long), with(resumeFrame(t, 2), "transition_id", long),
		with(endFrame(t, 3), "transition_id", long), with(stopFrame(t, 1), "action_id", long),
		with(pauseFrame(t, 1), "action_id", strings.Repeat("y", 1<<20)),
	}
	for _, frame := range oversized {
		socket.HandleMessage(meantFor(t, frame, "data", "1", connectionA))
	}
	socket.HandleMessage(meantFor(t, with(pauseFrame(t, 1), "type", strings.Repeat("z", 1<<20)), "data", "1", connectionB))
	assert.Zero(t, server.resultCount())
	assert.Zero(t, control.total())
	assert.Empty(t, socket.workSessions.sessions)
	assert.Empty(t, socket.workSessions.receipts)
	assert.Contains(t, logs.String(), "zzz")
	assert.Less(t, logs.Len(), 8<<10)

	socket.HandleMessage(meantFor(t, with(pauseFrame(t, 1), "transition_id", long[1:]), "data", "1", connectionA))
	assert.Equal(t, controlResultConfirmed, server.lastResult(t).Result)

	useLease(t, false)
	unprotected := &ControlClient{workSessions: newTestRegistry(server)}
	unprotected.HandleMessage(oversized[0])
	assert.Equal(t, 2, server.resultCount(), "as before without protection")
	assert.Equal(t, long, server.lastResult(t).TransitionID)
}

func TestARepeatOfACancelledCommandGetsNoAnswer(t *testing.T) {
	grant := admitted(useLease(t, true), connectionA, "1")
	journal := &memJournal{}
	dispatcher := &cancelTestDispatcher{started: make(chan struct{}), block: true}
	client := newBoundClient(t, grant, journal, dispatcher)
	cancel := func(id string) {
		client.commandRequestHandler(meantFor(t, []byte(`{"query":"cancel","command":{"id":"`+id+`"}}`), "command", "1", connectionA))
	}
	client.command("cancelled", "1", connectionA)
	receive(t, dispatcher.started, "the start")
	cancel("cancelled")
	assert.Equal(t, true, receiveCancelReport(t, client.reports)["cancelled"])
	answered := client.sent()

	journal.breakDown(true)
	client.command("cancelled", "1", connectionA)
	assert.Equal(t, answered, client.sent(), "the journal failed")
	cancel("early")
	client.command("early", "1", connectionA)
	assert.Equal(t, false, receiveCancelReport(t, client.reports)["success"], "a command that was never answered still is")

	answered = client.sent()
	grant.End()
	admitted(agentlease.Agent, connectionB, "1")
	client.command("cancelled", "1", connectionA)
	assert.Equal(t, answered, client.sent(), "the connection ended")
	assert.EqualValues(t, 1, dispatcher.calls.Load())
}
