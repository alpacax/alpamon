package runner

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/alpacax/alpamon/v2/pkg/accessoutbox/accessoutboxtest"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newSessionEventPipe closes both ends on cleanup because handleSessionEvent
// leaves closing unixConn to its caller, and in these tests that is the test.
func newSessionEventPipe(t *testing.T) (server, client net.Conn) {
	t.Helper()
	server, client = net.Pipe()
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})
	return server, client
}

// TestSessionEventRequest_ParsesWithoutOptionalFields verifies that
// rhost/tty may be absent (local console logins have no rhost).
func TestSessionEventRequest_ParsesWithoutOptionalFields(t *testing.T) {
	raw := `{"type":"session_event","username":"root","service":"login","pid":701,"ppid":700}`

	var req SessionEventRequest
	require.NoError(t, json.Unmarshal([]byte(raw), &req), "unmarshal failed")
	assert.Equal(t, "root", req.Username, "unexpected fields: %+v", req)
	assert.Equal(t, "login", req.Service, "unexpected fields: %+v", req)
	assert.Empty(t, req.RHost, "rhost/tty should default to empty")
	assert.Empty(t, req.TTY, "rhost/tty should default to empty")
}

// TestResolveSessionEvent_UnknownSessionBuildsEvent verifies that a
// session with no tracker entry produces an emittable event.
func TestResolveSessionEvent_UnknownSessionBuildsEvent(t *testing.T) {
	am := newTestAuthManager()

	req := SessionEventRequest{
		Type:     "session_event",
		Username: "alice",
		Service:  "sshd",
		RHost:    "203.0.113.5",
		TTY:      "pts/1",
		PID:      712345,
		PPID:     712340,
	}

	event, emit := am.resolveSessionEvent(req)
	require.True(t, emit, "expected emit=true for unknown session")
	assert.Equal(t, "alice", event.Username, "event fields not copied: %+v", event)
	assert.Equal(t, "sshd", event.Service, "event fields not copied: %+v", event)
	assert.Equal(t, "203.0.113.5", event.RHost, "event fields not copied: %+v", event)
	assert.Equal(t, "pts/1", event.TTY, "event fields not copied: %+v", event)
	assert.Equal(t, 712345, event.PID, "event fields not copied: %+v", event)
	assert.Equal(t, 712340, event.PPID, "event fields not copied: %+v", event)
	assert.False(t, event.Timestamp.IsZero(), "Timestamp should be set")
	_, err := uuid.Parse(event.EventID)
	assert.NoError(t, err, "EventID should be a uuid, got %q", event.EventID)
}

// TestResolveSessionEvent_EventIDIsUnique verifies each resolved session
// gets its own idempotency key, so two logins are never deduplicated into
// one server-side.
func TestResolveSessionEvent_EventIDIsUnique(t *testing.T) {
	am := newTestAuthManager()
	req := SessionEventRequest{
		Type: "session_event", Username: "alice", Service: "sshd",
		PID: 712345, PPID: 712340,
	}

	first, _ := am.resolveSessionEvent(req)
	second, _ := am.resolveSessionEvent(req)

	assert.NotEqual(t, first.EventID, second.EventID, "expected distinct EventIDs")
}

// TestResolveSessionEvent_WebshSessionSuppressed verifies that a caller
// whose ppid maps to a tracked Websh session is suppressed (e.g. su run
// inside a Websh terminal).
func TestResolveSessionEvent_WebshSessionSuppressed(t *testing.T) {
	am := newTestAuthManager()
	am.AddPIDSessionMapping(5555, &SessionInfo{
		SessionID: "sess-1",
		Requests:  make(map[string]*SudoRequest),
	})

	req := SessionEventRequest{PID: 424242, PPID: 5555, Username: "alice", Service: "su"}

	_, emit := am.resolveSessionEvent(req)
	assert.False(t, emit, "expected suppression for tracked Websh session")
}

// TestResolveSessionEvent_CommandSessionSuppressed verifies the same for
// deploy shell Command tracker entries.
func TestResolveSessionEvent_CommandSessionSuppressed(t *testing.T) {
	am := newTestAuthManager()
	am.AddPIDCommandMapping(6666, "cmd-uuid-9", "bob")

	req := SessionEventRequest{PID: 424243, PPID: 6666, Username: "bob", Service: "su"}

	_, emit := am.resolveSessionEvent(req)
	assert.False(t, emit, "expected suppression for tracked Command session")
}

// fakeParents turns a pid->ppid table into the parentOf lookup ancestorPIDs
// takes, so process topologies can be asserted without spawning processes.
func fakeParents(tree map[int]int) func(int) (int, bool) {
	return func(pid int) (int, bool) {
		ppid, ok := tree[pid]
		return ppid, ok
	}
}

// TestAncestorPIDs_WalksChain verifies the walk returns ancestors nearest
// first and stops at init.
func TestAncestorPIDs_WalksChain(t *testing.T) {
	// su(400) -> sudo monitor(300) -> sudo(200) -> websh shell(100) -> init(1)
	got := ancestorPIDs(400, fakeParents(map[int]int{400: 300, 300: 200, 200: 100, 100: 1}))

	want := []int{300, 200, 100}
	require.Equal(t, want, got, "chain")
}

// TestAncestorPIDs_StopsOnBrokenLink verifies a process reparented to init
// (setsid, nohup with a double fork, systemd-run) ends the walk instead of
// silently jumping to an unrelated tree.
func TestAncestorPIDs_StopsOnBrokenLink(t *testing.T) {
	assert.Empty(t, ancestorPIDs(400, fakeParents(map[int]int{400: 1})), "a process reparented to init has no usable ancestors")
	assert.Empty(t, ancestorPIDs(400, fakeParents(map[int]int{})), "an unreadable parent must end the walk")
}

// TestAncestorPIDs_BoundedAndLoopSafe verifies the walk cannot run away: a
// self-parenting pid terminates, and a deep chain is capped.
func TestAncestorPIDs_BoundedAndLoopSafe(t *testing.T) {
	assert.Empty(t, ancestorPIDs(400, fakeParents(map[int]int{400: 400})), "a self-parenting pid must not be walked")

	deep := make(map[int]int)
	for pid := 100; pid < 200; pid++ {
		deep[pid] = pid + 1
	}
	assert.Len(t, ancestorPIDs(100, fakeParents(deep)), maxSessionAncestorDepth, "walk depth")
}

// TestLookupSessionAncestor_SudoUsePtyTopology pins the case the direct
// (sid, ppid) pair cannot see. With sudo's use_pty on (the default on current
// Debian/Ubuntu) `sudo su -` inside Websh runs su in a session created by
// sudo's monitor, so su's sid is the monitor and su's parent is the monitor —
// neither is tracked. Only the grandparent chain still reaches the Websh PTY
// leader.
func TestLookupSessionAncestor_SudoUsePtyTopology(t *testing.T) {
	const (
		webshLeaderPID = 100
		sudoPID        = 200
		monitorPID     = 300
		suPID          = 400
	)
	am := newTestAuthManager()
	am.AddPIDSessionMapping(webshLeaderPID, &SessionInfo{
		SessionID: "sess-1",
		Requests:  make(map[string]*SudoRequest),
	})

	am.mu.RLock()
	_, direct := am.lookupSessionLocked(monitorPID, true, monitorPID)
	am.mu.RUnlock()
	require.False(t, direct, "test topology is wrong: the direct lookup must miss")

	chain := ancestorPIDs(suPID, fakeParents(map[int]int{
		suPID: monitorPID, monitorPID: sudoPID, sudoPID: webshLeaderPID, webshLeaderPID: 1,
	}))
	am.mu.RLock()
	session, found := am.lookupSessionAncestorLocked(chain)
	am.mu.RUnlock()

	require.True(t, found, "su under sudo use_pty must resolve to the Websh session via its ancestors")
	assert.Equal(t, "sess-1", session.SessionID)
}

func TestLookupSessionAncestor_UntrackedChainFindsNoSession(t *testing.T) {
	am := newTestAuthManager()
	am.AddPIDSessionMapping(100, &SessionInfo{
		SessionID: "sess-1",
		Requests:  make(map[string]*SudoRequest),
	})

	// sshd child(900) -> sshd daemon(800) -> init.
	chain := ancestorPIDs(900, fakeParents(map[int]int{900: 800, 800: 1}))
	am.mu.RLock()
	_, found := am.lookupSessionAncestorLocked(chain)
	am.mu.RUnlock()

	assert.False(t, found, "an untracked ancestor chain must not resolve to a session")
}

// TestResolveSessionEvent_TruncatesToServerLimits verifies each string is cut
// to the server's max_length. An over-length field would come back as a 400,
// which this client treats as permanent, losing the whole audit record.
func TestResolveSessionEvent_TruncatesToServerLimits(t *testing.T) {
	am := newTestAuthManager()

	event, emit := am.resolveSessionEvent(SessionEventRequest{
		Username: strings.Repeat("u", maxAccessEventUsernameLen+10),
		Service:  strings.Repeat("s", maxAccessEventServiceLen+10),
		RHost:    strings.Repeat("r", maxAccessEventRHostLen+10),
		TTY:      strings.Repeat("t", maxAccessEventTTYLen+10),
		PID:      712345,
		PPID:     712340,
	})
	require.True(t, emit, "expected emit=true for unknown session")

	for _, tc := range []struct {
		field string
		got   string
		want  int
	}{
		{"username", event.Username, maxAccessEventUsernameLen},
		{"service", event.Service, maxAccessEventServiceLen},
		{"rhost", event.RHost, maxAccessEventRHostLen},
		{"tty", event.TTY, maxAccessEventTTYLen},
	} {
		assert.Len(t, tc.got, tc.want, "%s", tc.field)
	}
}

// TestTruncateRunes_CutsOnCodepointBoundary verifies a multi-byte rune is
// never split, which would put invalid UTF-8 on the wire.
func TestTruncateRunes_CutsOnCodepointBoundary(t *testing.T) {
	got, cut := truncateRunes("héllo", 2)
	require.True(t, cut, "expected cut=true")
	assert.Equal(t, "hé", got)
	assert.True(t, utf8.ValidString(got), "truncation produced invalid UTF-8: %q", got)

	got, cut = truncateRunes("héllo", 5)
	assert.False(t, cut, "a string within the limit must pass through unchanged")
	assert.Equal(t, "héllo", got, "a string within the limit must pass through unchanged")
}

// TestResolveSessionEvent_ClampsNegativePPID verifies a malformed frame cannot
// produce a payload the server's PositiveIntegerField would reject outright.
func TestResolveSessionEvent_ClampsNegativePPID(t *testing.T) {
	am := newTestAuthManager()

	event, emit := am.resolveSessionEvent(SessionEventRequest{
		Username: "alice", Service: "sshd", PID: 712345, PPID: -1,
	})
	require.True(t, emit, "expected emit=true for unknown session")
	assert.Equal(t, 0, event.PPID)
}

// readSessionEventAck reads and decodes the ack written to the client
// end of a net.Pipe by handleSessionEvent.
func readSessionEventAck(t *testing.T, client net.Conn) SessionEventResponse {
	t.Helper()
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, err := client.Read(buf)
	require.NoError(t, err, "failed to read ack")
	var resp SessionEventResponse
	require.NoErrorf(t, json.Unmarshal(buf[:n], &resp), "invalid ack JSON %q", buf[:n])
	return resp
}

// handleSessionEventSync runs handleSessionEvent to completion and returns
// the ack PAM would have read.
func handleSessionEventSync(t *testing.T, am *AuthManager, raw []byte) SessionEventResponse {
	t.Helper()
	server, client := newSessionEventPipe(t)
	done := make(chan struct{})
	go func() {
		am.handleSessionEvent(raw, server)
		close(done)
	}()
	resp := readSessionEventAck(t, client)
	<-done
	if am.outbox != nil {
		am.outbox.flush()
	}
	return resp
}

func newSessionEventTestAuthManager(t *testing.T) (*AuthManager, *accessEventOutbox) {
	t.Helper()
	o := newTestOutbox(t, newFakeOutboxClock(), &fakeAccessEventSender{})
	am := newTestAuthManager()
	am.outbox = o
	return am, o
}

// TestHandleSessionEvent_AcksAndStores verifies the happy path: a valid
// non-Alpacon session_event is acked and the event lands in the outbox.
func TestHandleSessionEvent_AcksAndStores(t *testing.T) {
	am, o := newSessionEventTestAuthManager(t)
	am.detectLocalAccess = true

	raw := []byte(`{"type":"session_event","username":"alice","service":"sshd","rhost":"203.0.113.5","tty":"pts/1","pid":712345,"ppid":712340}`)
	server, client := newSessionEventPipe(t)
	done := make(chan struct{})
	go func() {
		am.handleSessionEvent(raw, server)
		close(done)
	}()
	resp := readSessionEventAck(t, client)
	assert.Equal(t, "session_event_response", resp.Type, "unexpected ack: %+v", resp)
	assert.True(t, resp.Received, "unexpected ack: %+v", resp)
	// The connection is closed before the insert, so a PAM module that reads
	// to EOF is not held up by the database.
	_, err := client.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
	<-done
	o.flush()

	rows := outboxRows(t, o)
	require.Len(t, rows, 1, "the event must be stored")
	var ev NonAlpaconAccessEvent
	require.NoError(t, json.Unmarshal(rows[0].Payload, &ev))
	assert.Equal(t, rows[0].ID, ev.EventID, "the row is keyed by the event id")
	assert.Equal(t, "alice", ev.Username, "unexpected event: %+v", ev)
	assert.Equal(t, "sshd", ev.Service, "unexpected event: %+v", ev)
	assert.True(t, ev.Timestamp.Equal(rows[0].CreatedAt), "the row keeps the host-recorded time")
}

// TestHandleSessionEvent_MalformedJSONAcksFalse verifies fail-open
// behavior on garbage input: PAM still gets an answer, nothing is stored.
func TestHandleSessionEvent_MalformedJSONAcksFalse(t *testing.T) {
	am, o := newSessionEventTestAuthManager(t)
	am.detectLocalAccess = true

	resp := handleSessionEventSync(t, am, []byte(`{not-json`))
	assert.False(t, resp.Received, "expected received=false for malformed input, got %+v", resp)
	assert.Empty(t, outboxRows(t, o), "must not store malformed input")
}

// TestHandleSessionEvent_SuppressedStillAcks verifies Alpacon-originated
// sessions are acked but not stored.
func TestHandleSessionEvent_SuppressedStillAcks(t *testing.T) {
	am, o := newSessionEventTestAuthManager(t)
	am.detectLocalAccess = true
	am.AddPIDSessionMapping(5555, &SessionInfo{
		SessionID: "sess-1",
		Requests:  make(map[string]*SudoRequest),
	})

	raw := []byte(`{"type":"session_event","username":"alice","service":"su","pid":424242,"ppid":5555}`)
	resp := handleSessionEventSync(t, am, raw)
	assert.Truef(t, resp.Received, "suppressed events must still ack true, got %+v", resp)
	assert.Empty(t, outboxRows(t, o), "must not store a tracked Alpacon session")
}

// TestHandleSessionEvent_FlagOffDoesNotStore verifies the policy gate:
// detection default-off means ack-only behavior.
func TestHandleSessionEvent_FlagOffDoesNotStore(t *testing.T) {
	am, o := newSessionEventTestAuthManager(t)

	raw := []byte(`{"type":"session_event","username":"alice","service":"sshd","pid":712345,"ppid":712340}`)
	resp := handleSessionEventSync(t, am, raw)
	assert.Truef(t, resp.Received, "flag-off events must still ack true, got %+v", resp)
	assert.Empty(t, outboxRows(t, o), "must not store while detect_local_access is off")
}

// TestHandleSessionEvent_WithoutStoreStillAcks covers an AuthManager that was
// never given a database: the ack still goes out and nothing panics.
func TestHandleSessionEvent_WithoutStoreStillAcks(t *testing.T) {
	am := newTestAuthManager()
	am.detectLocalAccess = true

	raw := []byte(`{"type":"session_event","username":"alice","service":"sshd","pid":712345,"ppid":712340}`)
	assert.True(t, handleSessionEventSync(t, am, raw).Received)
}

// TestUpdateDetectLocalAccess verifies the policy flag setter mirrors
// UpdateBlockLocalSudo semantics.
func TestUpdateDetectLocalAccess(t *testing.T) {
	am := newTestAuthManager()

	require.False(t, am.detectLocalAccess, "detect_local_access must default to false")
	am.UpdateDetectLocalAccess(true)
	assert.True(t, am.detectLocalAccess, "expected detect_local_access=true after update")
	am.UpdateDetectLocalAccess(false)
	assert.False(t, am.detectLocalAccess, "expected detect_local_access=false after update")
}

// TestAccessPolicy_ParsesDetectLocalAccess verifies the sync payload
// field mapping.
func TestAccessPolicy_ParsesDetectLocalAccess(t *testing.T) {
	raw := `{"block_local_sudo":false,"detect_local_access":true}`

	var policy AccessPolicy
	require.NoError(t, json.Unmarshal([]byte(raw), &policy), "unmarshal failed")
	assert.True(t, policy.DetectLocalAccess, "expected DetectLocalAccess=true")
	require.NotNil(t, policy.BlockLocalSudo)
	assert.False(t, *policy.BlockLocalSudo, "expected BlockLocalSudo=false")
}

func TestAccessPolicyOmittedBlockLocalSudo(t *testing.T) {
	var policy AccessPolicy
	require.NoError(t, json.Unmarshal([]byte("{}"), &policy))
	assert.Nil(t, policy.BlockLocalSudo)
}

// suLoginFrame is the session_event one `su -` sends from a terminal: no
// rhost, a tty, and the pid of the su process.
const suLoginFrame = `{"type":"session_event","username":"alice","service":"su-l","tty":"/dev/pts/3","pid":812345,"ppid":812300}`

// TestHandleSessionEvent_RepeatedEventStoredOnce reproduces a hook registered
// for both su and su-l, where su-l includes su: one `su -` runs the hook twice
// in the same PAM transaction and sends the same frame twice. Only one login
// may be stored.
func TestHandleSessionEvent_RepeatedEventStoredOnce(t *testing.T) {
	am, o := newSessionEventTestAuthManager(t)
	am.detectLocalAccess = true

	assert.True(t, handleSessionEventSync(t, am, []byte(suLoginFrame)).Received)
	assert.True(t, handleSessionEventSync(t, am, []byte(suLoginFrame)).Received, "a repeat is still acked")

	assert.Len(t, outboxRows(t, o), 1, "one su must be stored as one login")
}

// suLoginRequest is suLoginFrame as a request, for tests that vary one field.
func suLoginRequest() SessionEventRequest {
	return SessionEventRequest{
		Type:     "session_event",
		Username: "alice",
		Service:  "su-l",
		TTY:      "/dev/pts/3",
		PID:      812345,
		PPID:     812300,
	}
}

// storeSessionEvents runs each request through intake on a fake clock that
// advances by gap between them, and returns how many outbox rows resulted.
func storeSessionEvents(t *testing.T, gap time.Duration, requests ...SessionEventRequest) int {
	t.Helper()
	am, o := newSessionEventTestAuthManager(t)
	am.detectLocalAccess = true
	clock := newFakeOutboxClock()
	am.sessionRepeats.now = clock.Now

	for _, req := range requests {
		raw, err := json.Marshal(req)
		require.NoError(t, err)
		require.True(t, handleSessionEventSync(t, am, raw).Received)
		clock.Advance(gap)
	}
	return len(outboxRows(t, o))
}

// TestHandleSessionEvent_DistinctLoginsAreBothStored verifies that two logins
// differing in any one identifying field are never taken for a repeat.
func TestHandleSessionEvent_DistinctLoginsAreBothStored(t *testing.T) {
	cases := map[string]func(*SessionEventRequest){
		"username": func(r *SessionEventRequest) { r.Username = "bob" },
		"service":  func(r *SessionEventRequest) { r.Service = "su" },
		"rhost":    func(r *SessionEventRequest) { r.RHost = "203.0.113.5" },
		"tty":      func(r *SessionEventRequest) { r.TTY = "/dev/pts/4" },
		"pid":      func(r *SessionEventRequest) { r.PID++ },
		"ppid":     func(r *SessionEventRequest) { r.PPID++ },
	}
	for field, change := range cases {
		t.Run(field, func(t *testing.T) {
			other := suLoginRequest()
			change(&other)
			assert.Equal(t, 2, storeSessionEvents(t, time.Millisecond, suLoginRequest(), other))
		})
	}
}

// TestHandleSessionEvent_RepeatWindow verifies the same event is dropped only
// while it is inside the window, measured from the stored one.
func TestHandleSessionEvent_RepeatWindow(t *testing.T) {
	justInside := sessionEventRepeatWindow - time.Millisecond
	assert.Equal(t, 1, storeSessionEvents(t, justInside, suLoginRequest(), suLoginRequest()), "a repeat inside the window is dropped")
	assert.Equal(t, 2, storeSessionEvents(t, sessionEventRepeatWindow, suLoginRequest(), suLoginRequest()), "the same event after the window is a new login")
}

// TestHandleSessionEvent_IncompleteEventIsNeverARepeat verifies an event that
// lacks an identifying field is always stored, because without it two
// separate logins could look identical.
func TestHandleSessionEvent_IncompleteEventIsNeverARepeat(t *testing.T) {
	cases := map[string]func(*SessionEventRequest){
		"tty":  func(r *SessionEventRequest) { r.TTY = "" },
		"ppid": func(r *SessionEventRequest) { r.PPID = 0 },
	}
	for field, change := range cases {
		t.Run(field, func(t *testing.T) {
			req := suLoginRequest()
			change(&req)
			assert.Equal(t, 2, storeSessionEvents(t, time.Millisecond, req, req))
		})
	}
}

// TestHandleSessionEvent_RepeatOfAnEventTheQueueDroppedIsStored verifies that
// when the outbox queue is full and drops the first copy, the identical frame
// after it is stored rather than dropped as a repeat of an event that was
// never kept.
func TestHandleSessionEvent_RepeatOfAnEventTheQueueDroppedIsStored(t *testing.T) {
	o := newAccessEventOutbox(accessoutboxtest.NewMemStore(), (&fakeAccessEventSender{}).send)
	o.inbox = make(chan accessOutboxWrite, 1)
	require.True(t, o.enqueue(newTestAccessEvent(newFakeOutboxClock(), "bob")), "fills the queue")
	am := newTestAuthManager()
	am.outbox = o
	am.detectLocalAccess = true

	// The writer is not running yet, so this copy finds the queue full.
	server, client := newSessionEventPipe(t)
	done := make(chan struct{})
	go func() {
		am.handleSessionEvent([]byte(suLoginFrame), server)
		close(done)
	}()
	assert.True(t, readSessionEventAck(t, client).Received)
	<-done

	o.startWriter()
	t.Cleanup(func() { o.stop(5 * time.Second) })
	// Waits until the writer has taken the filler, so the queue has room.
	o.flush()
	assert.True(t, handleSessionEventSync(t, am, []byte(suLoginFrame)).Received)

	rows := outboxRows(t, o)
	require.Len(t, rows, 2, "the filler and the second copy are stored")
	var ev NonAlpaconAccessEvent
	require.NoError(t, json.Unmarshal(rows[1].Payload, &ev))
	assert.Equal(t, "alice", ev.Username)
}

func TestResolveSessionEvent_GivenTrackedPID_WhenResolved_ThenOnlyAReusedPIDEmits(t *testing.T) {
	pid := os.Getpid() // a live process, so its start time can be read
	start, _ := sudoProcessStart(pid)
	require.NotZero(t, start)
	tests := map[string]struct {
		registered uint64
		emit       bool
	}{
		"same process":       {start, false},
		"recycled pid":       {start + 1, true},
		"start time unknown": {0, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			am := newTestAuthManager()
			am.AddPIDSessionMapping(pid, &SessionInfo{SessionID: "sess-1"})
			am.pidToSessionMap[pid].leaderStart = tt.registered

			_, emit := am.resolveSessionEvent(SessionEventRequest{PID: 712345, PPID: pid, Username: "alice", Service: "su"})

			assert.Equal(t, tt.emit, emit)
		})
	}
}

func TestTrackedSession_GivenReusedParent_WhenItExitsBeforeTheAncestorWalk_ThenItsEntryStaysRejected(t *testing.T) {
	const parent, grandparent = 100, 200
	live := &SessionInfo{SessionID: "live", leaderStart: 7}
	tests := map[string]struct {
		grandparent *SessionInfo
		want        *SessionInfo
	}{
		"no other tracked ancestor": {nil, nil},
		"tracked grandparent":       {live, live},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			am := newTestAuthManager()
			am.pidToSessionMap[parent] = &SessionInfo{SessionID: "stale", leaderStart: 1}
			am.pidToSessionMap[grandparent] = tt.grandparent
			starts := map[int]uint64{parent: 2, grandparent: 7}
			startOf := func(pid int) (uint64, bool) { return starts[pid], starts[pid] == 0 }
			ancestors := func() []int {
				delete(starts, parent) // the parent exits once its own parent has been read
				return []int{parent, grandparent}
			}

			got := am.trackedSession([]int{parent}, ancestors, startOf)

			assert.Same(t, tt.want, got)
		})
	}
}

func TestTrackedSession_GivenExitedLeader_WhenAnEarlierEventReadItsStart_ThenOnlyAConfirmedReuseStaysRejected(t *testing.T) {
	const leader = 100
	tests := map[string]struct {
		firstStart uint64
		matches    bool
	}{
		"reuse confirmed by the first event": {2, false},
		"start time never read":              {0, true},
		"same process on the first event":    {1, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			am := newTestAuthManager()
			session := &SessionInfo{SessionID: "sess-1", leaderStart: 1}
			am.pidToSessionMap[leader] = session
			noAncestors := func() []int { return nil }
			first := am.trackedSession([]int{leader}, noAncestors, func(int) (uint64, bool) { return tt.firstStart, tt.firstStart == 0 })

			second := am.trackedSession([]int{leader}, noAncestors, func(int) (uint64, bool) { return 0, true })

			assert.Equal(t, tt.matches, first != nil)
			assert.Equal(t, tt.matches, second != nil)
			routed, _ := am.lookupSessionLocked(leader, true, leader)
			assert.Same(t, session, routed, "sudo routing must not depend on the session event check")
		})
	}
}

func TestTrackedSession_GivenReusedPID_WhenItIsRegisteredAgain_ThenTheNewRegistrationMatches(t *testing.T) {
	pid := os.Getpid()
	for name, duringRead := range map[string]bool{"after the event": false, "while the event reads the start time": true} {
		t.Run(name, func(t *testing.T) {
			am := newTestAuthManager()
			session := &SessionInfo{SessionID: "sess-1"}
			am.AddPIDSessionMapping(pid, session)
			require.NotZero(t, session.leaderStart)
			session.leaderStart++
			noAncestors := func() []int { return nil }
			rejected := am.trackedSession([]int{pid}, noAncestors, func(pid int) (uint64, bool) {
				start, absent := sudoProcessStart(pid)
				if duringRead {
					am.AddPIDSessionMapping(pid, session)
				}
				return start, absent
			})
			require.Nil(t, rejected)
			if !duringRead {
				am.AddPIDSessionMapping(pid, session)
			}

			got := am.trackedSession([]int{pid}, noAncestors, sudoProcessStart)

			assert.Same(t, session, got)
		})
	}
}

func TestTrackedSession_GivenOverlappingEvents_WhenOneConfirmsTheReuse_ThenTheOtherRejectsTheEntryToo(t *testing.T) {
	const leader = 100
	noAncestors := func() []int { return nil }
	for name, removed := range map[string]bool{"entry still tracked": false, "entry removed meanwhile": true} {
		t.Run(name, func(t *testing.T) {
			am := newTestAuthManager()
			am.pidToSessionMap[leader] = &SessionInfo{SessionID: "stale", leaderStart: 1}
			confirmReuse := func(int) (uint64, bool) {
				if removed {
					am.RemovePIDSessionMapping(leader)
				}
				return 2, false
			}

			// The other event runs to its end after this one has read the entry, then the leader exits.
			got := am.trackedSession([]int{leader}, noAncestors, func(int) (uint64, bool) {
				assert.Nil(t, am.trackedSession([]int{leader}, noAncestors, confirmReuse))
				return 0, true
			})

			assert.Nil(t, got)
		})
	}
}
