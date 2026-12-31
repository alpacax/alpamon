package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/rs/zerolog/log"
)

// capabilityWorkSessionControl says this agent applies Work Session control
// messages and reports their results.
const capabilityWorkSessionControl = "work_session_control_v1"

const (
	workSessionControlStateURL   = "/api/work-sessions/sessions/%s/control-state/"
	workSessionControlResultsURL = "/api/servers/%s/work-session-control-results/"
	workSessionControlStateWait  = 10 * time.Second

	workSessionProcessInventoryURL = "/api/servers/%s/work-session-process-inventory/"
	// workSessionInventoryInterval is how often a paused session's processes
	// are reported again.
	workSessionInventoryInterval = 30 * time.Second
	// workSessionInventoryLimit caps the entries of one report.
	workSessionInventoryLimit = 100
	// workSessionArgsLimit caps the argument bytes of one entry.
	workSessionArgsLimit = 1024
	// workSessionEndedLimit caps the ended sessions kept to answer a resent
	// End with its receipt. An older one is read from the server again.
	workSessionEndedLimit = 256
)

// Kinds of owned work.
const (
	ownedKindCommand  = "command"
	ownedKindTerminal = "terminal"
)

// Process states in an inventory entry.
const (
	processRunning = "running"
	processStopped = "stopped"
)

// Applied states of a Work Session on this host. "ended" covers every
// terminal server state.
const (
	workSessionActive = "active"
	workSessionPaused = "paused"
	workSessionEnded  = "ended"
)

// Control result values.
const (
	controlResultConfirmed   = "confirmed"
	controlResultFailed      = "failed"
	controlResultUnsupported = "unsupported"
)

// Error codes of a process action's result.
const (
	errorCodeSurvivors      = "survivors"
	errorCodeProcessControl = "process_control_failed"
	errorCodeInputInFlight  = "input_in_flight"
)

var (
	errWorkSessionStateUnknown = errors.New("work session control state could not be read")
	errWorkSessionNotFound     = errors.New("work session control state not found")
	errWorkSessionPaused       = errors.New("work session is paused")
	errWorkSessionEnded        = errors.New("work session has ended")
	errWorkSessionExpired      = errors.New("work session has expired")
	errWorkSessionStale        = errors.New("work session revision is stale")
	errWorkSessionNoRegistry   = errors.New("work session control is not available")
	errWorkSessionAttribution  = errors.New("invalid work session attribution")

	// errProcessControlUnsupported is what a WorkSessionProcessController
	// returns for a process action this host cannot perform.
	errProcessControlUnsupported = errors.New("process control is not supported")
	// errProcessSurvivors is what a process action returns when an owned
	// process did not reach the requested effect.
	errProcessSurvivors = errors.New("survivors")
	// errInputInFlight is what a fencing control returns when a terminal
	// write that started before the fence has not returned, so its input may
	// still reach the terminal.
	errInputInFlight = errors.New("terminal input still in flight")
)

// WorkSessionSnapshot is the server's authoritative control state of one
// session, read from the control-state endpoint.
type WorkSessionSnapshot struct {
	State     string                `json:"state"`
	Revision  protocol.Uint64String `json:"revision"`
	ExpiresAt time.Time             `json:"expires_at"`
	// EndProcesses says whether an ended session's processes are ended. The
	// server sends false for a session that ended without an End to this
	// host, such as one that expired while active: it is fenced and its
	// processes keep running. A server that predates the field leaves it out.
	EndProcesses *bool `json:"end_processes,omitempty"`
}

// endsProcesses reports whether reconciling to this snapshot ends the
// session's processes. A missing field keeps the older behavior: ended ends
// them.
func (s WorkSessionSnapshot) endsProcesses() bool {
	return s.EndProcesses == nil || *s.EndProcesses
}

// WorkSessionSurvivor names one owned process that outlived a Stop or End.
type WorkSessionSurvivor struct {
	CommandID string `json:"command_id"`
	PID       int    `json:"pid"`
	PGID      int    `json:"pgid"`
}

// WorkSessionControlResult is the receipt for one control message, posted
// to the server over agent-authenticated HTTP.
type WorkSessionControlResult struct {
	Type          string                `json:"type"`
	WorkSessionID string                `json:"work_session_id"`
	TransitionID  string                `json:"transition_id,omitempty"`
	ActionID      string                `json:"action_id,omitempty"`
	Revision      protocol.Uint64String `json:"revision"`
	State         string                `json:"state"`
	Result        string                `json:"result"`
	ObservedAt    string                `json:"observed_at"`
	AffectedTrees uint32                `json:"affected_trees"`
	Survivors     []WorkSessionSurvivor `json:"survivors"`
	Error         string                `json:"error,omitempty"`
}

// workSessionControl is the data of one Work Session control frame.
type workSessionControl struct {
	Type            string                `json:"type"`
	ProtocolVersion int                   `json:"protocol_version"`
	WorkSessionID   string                `json:"work_session_id"`
	TransitionID    string                `json:"transition_id"`
	ActionID        string                `json:"action_id"`
	Revision        protocol.Uint64String `json:"revision"`
	State           string                `json:"state"`
	ExpiresAt       string                `json:"expires_at"`
	Reason          string                `json:"reason"`
	// HostGeneration was checked before. Only a protected installation has one.
	HostGeneration string `json:"host_generation"`
}

// controlTargetState maps a transition message type to the state it sets.
var controlTargetState = map[string]string{
	"work_session_pause":  workSessionPaused,
	"work_session_resume": workSessionActive,
	"work_session_end":    workSessionEnded,
}

const workSessionStopProcesses = "work_session_stop_processes"

// isWorkSessionControl reports whether a control frame type belongs to the
// registry.
func isWorkSessionControl(kind string) bool {
	_, ok := controlTargetState[kind]
	return ok || kind == workSessionStopProcesses
}

// ProcessEffect is what a process action reached.
type ProcessEffect struct {
	AffectedTrees uint32
	Survivors     []WorkSessionSurvivor
}

// WorkSessionProcessController performs the process actions of Work Session
// control on the processes a session owns. Pause never calls it: a pause
// leaves running processes unchanged. A method returns
// errProcessControlUnsupported for an action this host cannot perform.
type WorkSessionProcessController interface {
	// Stop suspends every process group the session owns.
	Stop(id string, owned OwnedWork) (ProcessEffect, error)
	// Continue resumes only the process groups a Stop suspended.
	Continue(id string, owned OwnedWork) (ProcessEffect, error)
	// End terminates every process the session owns.
	End(id string, owned OwnedWork) (ProcessEffect, error)
}

// OwnedWork is the work a session owns on this host, by command ID.
type OwnedWork struct {
	Commands  []string
	Terminals []string
	// Sessions are the process sessions the session's commands and terminals
	// started, kept after a command finishes while its children live on.
	Sessions []OwnedSession
}

// OwnedSession is one process session a command or terminal started: its
// leader has PID SID. StartedAt is the leader's start time in Unix
// milliseconds, which tells a reused SID apart.
type OwnedSession struct {
	Kind      string
	CommandID string
	SID       int
	StartedAt int64
	revision  uint64 // admission revision, including starts registered after a fence
	missing   bool   // preserves a confirmed-absence observation until pruning
}

// WorkSessionProcess is one entry of a process inventory.
type WorkSessionProcess struct {
	Kind      string   `json:"kind"`
	CommandID string   `json:"command_id"`
	PID       int      `json:"pid"`
	PGID      int      `json:"pgid"`
	StartedAt string   `json:"started_at"`
	State     string   `json:"state"`
	Args      []string `json:"args"`
}

// WorkSessionProcessInventory reports the processes one paused session owns
// on this host.
type WorkSessionProcessInventory struct {
	WorkSessionID string                `json:"work_session_id"`
	Revision      protocol.Uint64String `json:"revision"`
	ObservedAt    string                `json:"observed_at"`
	Truncated     bool                  `json:"truncated"`
	Processes     []WorkSessionProcess  `json:"processes"`
}

// processInventory is implemented by a WorkSessionProcessController that can
// list the processes a session owns.
type processInventory interface {
	Inventory(owned OwnedWork) ([]WorkSessionProcess, error)
}

// cutArgs keeps the leading arguments whose bytes fit limit, cutting the
// last one at a UTF-8 boundary.
func cutArgs(args []string, limit int) []string {
	cut := []string{}
	for _, arg := range args {
		if len(arg) > limit {
			end := limit
			for end > 0 && !utf8.RuneStart(arg[end]) {
				end--
			}
			if end > 0 {
				cut = append(cut, arg[:end])
			}
			break
		}
		cut = append(cut, arg)
		limit -= len(arg)
	}
	return cut
}

// noProcessControl performs no process action. Nothing was stopped, so
// Continue reaches nothing; Stop and End are not supported.
type noProcessControl struct{}

func (noProcessControl) Stop(string, OwnedWork) (ProcessEffect, error) {
	return ProcessEffect{}, errProcessControlUnsupported
}

func (noProcessControl) Continue(string, OwnedWork) (ProcessEffect, error) {
	return ProcessEffect{}, nil
}

func (noProcessControl) End(string, OwnedWork) (ProcessEffect, error) {
	return ProcessEffect{}, errProcessControlUnsupported
}

// cancelProcessControl serves a host that cannot suspend a process group.
// Stop is unsupported. End applies the existing command cancel to every
// owned command and terminal, which on Windows terminates its job object,
// and reports unsupported: it does not observe the whole tree end.
type cancelProcessControl struct {
	cancel func(commandID string)
}

func (cancelProcessControl) Stop(string, OwnedWork) (ProcessEffect, error) {
	return ProcessEffect{}, errProcessControlUnsupported
}

func (cancelProcessControl) Continue(string, OwnedWork) (ProcessEffect, error) {
	return ProcessEffect{}, nil
}

func (c cancelProcessControl) End(_ string, owned OwnedWork) (ProcessEffect, error) {
	commands := slices.Concat(owned.Commands, owned.Terminals)
	if c.cancel != nil {
		for _, commandID := range commands {
			c.cancel(commandID)
		}
	}
	return ProcessEffect{AffectedTrees: uint32(len(commands))}, errProcessControlUnsupported
}

type workSessionRead struct {
	done chan struct{}
	err  error
}

type processStartBatch struct {
	count int
	done  chan struct{}
}

type trackedWorkSession struct {
	readWaiters   int
	starts        *processStartBatch
	startFences   []<-chan struct{}
	state         string
	revision      uint64
	expiresAt     time.Time
	retryExpiryAt time.Time
	deadlineHint  time.Time
	// known is true once the state is authoritative for this connection: read
	// from the server or set by a control message. Unknown state starts nothing.
	known            bool
	hasState         bool
	conflicted       bool
	keepProcesses    bool
	resumeOnExpiry   bool
	transitionID     string
	lastResult       *WorkSessionControlResult
	stopResults      map[string]WorkSessionControlResult
	controlVersion   uint64
	controlEffect    chan struct{}
	retryIdleCleanup bool
	controlEnd       *workSessionEndReceipt
	sudoContext      context.Context
	cancelSudo       context.CancelFunc
	sudoAttempts     map[*sudoAffirmativeAttempt]context.Context
	reading          *workSessionRead
	stopPending      map[string]struct{}

	commands  map[string][]uint64 // command ID -> revision of each live admission
	terminals map[string]terminalOwner
	processes map[int]OwnedSession

	// stopInventory ends paused inventory or ended-session ownership cleanup.
	stopInventory chan struct{}

	// ending is set while an End found by reconciliation is still to run.
	ending bool
	// reconciledEnd is what that End reached, until an End receipt counts it.
	reconciledEnd *ProcessEffect
	// input is held for reading across a terminal input check and its
	// write, and taken once by a control that fences input, before it
	// reports.
	input sync.RWMutex
	// inputWrites counts the terminal writes started under input that have
	// not returned.
	inputWrites atomic.Int32
	// endRunning is closed when the End whose processes are being ended,
	// outside r.actions, has recorded its outcome.
	endRunning chan struct{}
}

type terminalOwner struct {
	commandID string
	revision  uint64
}

func (s *trackedWorkSession) owned() OwnedWork {
	return s.ownedThrough(math.MaxUint64)
}

// ownedThrough includes delayed registrations from launches admitted before
// the fence, even when they publish after a later Resume.
func (s *trackedWorkSession) ownedThrough(revision uint64) OwnedWork {
	work := OwnedWork{Commands: []string{}, Terminals: []string{}}
	for id, admissions := range s.commands {
		if slices.Min(admissions) > revision {
			continue
		}
		work.Commands = append(work.Commands, id)
	}
	for _, terminal := range s.terminals {
		if terminal.revision > revision {
			continue
		}
		work.Terminals = append(work.Terminals, terminal.commandID)
	}
	slices.Sort(work.Commands)
	slices.Sort(work.Terminals)
	for _, process := range s.processes {
		if process.revision <= revision {
			work.Sessions = append(work.Sessions, process)
		}
	}
	slices.SortFunc(work.Sessions, func(a, b OwnedSession) int { return a.SID - b.SID })
	return work
}

// startFence seals the current batch under r.mu and captures outstanding
// reservations for a continuation that runs outside registry locks.
func (s *trackedWorkSession) startFence(seal bool) []<-chan struct{} {
	s.startFences = slices.DeleteFunc(s.startFences, func(done <-chan struct{}) bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	})
	if seal && s.starts != nil {
		s.startFences = append(s.startFences, s.starts.done)
		s.starts = nil
	}
	return slices.Clone(s.startFences)
}

func awaitProcessStarts(fences []<-chan struct{}) {
	for _, done := range fences {
		<-done
	}
}

func (s *trackedWorkSession) controlBusy() bool {
	if s.controlEffect != nil {
		select {
		case <-s.controlEffect:
		default:
			return true
		}
	}
	return s.reading != nil || s.readWaiters > 0
}

func (s *trackedWorkSession) idle() bool {
	return !s.controlBusy() && s.starts == nil && len(s.startFence(false)) == 0 && len(s.commands) == 0 && len(s.terminals) == 0 && len(s.processes) == 0 && len(s.stopPending) == 0
}

// WorkSessionRegistry indexes commands and terminals by Work Session and
// holds each session's applied control state. Admission, registration and
// the fence check share one lock. A published fence refuses new starts
// and effects wait for previously admitted starts to register or abort.
type WorkSessionRegistry struct {
	mu       sync.Mutex
	sessions map[string]*trackedWorkSession
	// ended lists the tracked ended sessions, oldest first.
	ended []string
	// stopped refuses terminal input and process starts during shutdown.
	stopped bool

	// actions orders reconciliation with release/adoption. When both locks
	// are needed, actions precedes mu. The control reader only takes mu.
	actions sync.Mutex
	// reports serializes inventory reports.
	reports sync.Mutex

	readState     func(ctx context.Context, id string) (WorkSessionSnapshot, error)
	postResult    func(result WorkSessionControlResult)
	postInventory func(inventory WorkSessionProcessInventory)
	processes     WorkSessionProcessController
	processStart  func(pid int) (int64, error)
	// sessionAlive reports whether an owned process session still has a
	// live member.
	sessionAlive  func(OwnedSession) bool
	sessionStatus func(OwnedSession) (bool, error)
	now           func() time.Time
	// inventoryInterval is how often a paused session is reported again.
	inventoryInterval time.Duration

	// serverID, journal and receipts serve a protected installation, which
	// answers a repeated control from receipts. They are nil otherwise.
	serverID string
	journal  DispatchJournal
	receipts map[string]WorkSessionControlResult
	unsaved  []savedReceipt // the first is being written
}

func newWorkSessionRegistry(
	readState func(ctx context.Context, id string) (WorkSessionSnapshot, error),
	postResult func(result WorkSessionControlResult),
) *WorkSessionRegistry {
	return &WorkSessionRegistry{
		sessions:     map[string]*trackedWorkSession{},
		readState:    readState,
		postResult:   postResult,
		processes:    noProcessControl{},
		processStart: processStartTime,
		sessionAlive: func(OwnedSession) bool {
			return false
		},
		now:               time.Now,
		inventoryInterval: workSessionInventoryInterval,
	}
}

// NewWorkSessionRegistry builds the registry that reads control state with
// session and posts results and inventories through the request queue.
// cancelCommand is the existing command cancel, which End applies to every
// owned command and terminal.
func NewWorkSessionRegistry(session *scheduler.Session, serverID string, cancelCommand func(id string)) *WorkSessionRegistry {
	r := newWorkSessionRegistry(
		func(ctx context.Context, id string) (WorkSessionSnapshot, error) {
			return readWorkSessionControlState(ctx, session, id)
		},
		func(result WorkSessionControlResult) {
			scheduler.Rqueue.Post(fmt.Sprintf(workSessionControlResultsURL, serverID), result, 10, time.Time{})
		},
	)
	r.serverID = serverID
	r.processes = newProcessControl(cancelCommand)
	r.sessionAlive = ownedSessionAlive
	r.sessionStatus = ownedSessionStatus
	r.postInventory = func(inventory WorkSessionProcessInventory) {
		scheduler.Rqueue.Post(fmt.Sprintf(workSessionProcessInventoryURL, serverID), inventory, 10, time.Time{})
	}
	return r
}

func readWorkSessionControlState(ctx context.Context, session *scheduler.Session, id string) (WorkSessionSnapshot, error) {
	if session == nil {
		return WorkSessionSnapshot{}, errWorkSessionStateUnknown
	}
	if err := protocol.ValidateWorkSessionID(id); err != nil {
		return WorkSessionSnapshot{}, err
	}
	body, status, err := session.GetWithContext(ctx, fmt.Sprintf(workSessionControlStateURL, id), workSessionControlStateWait)
	if err != nil {
		return WorkSessionSnapshot{}, err
	}
	if status == http.StatusNotFound {
		return WorkSessionSnapshot{}, errWorkSessionNotFound
	}
	if status != http.StatusOK {
		return WorkSessionSnapshot{}, fmt.Errorf("control state read returned %d", status)
	}
	var snapshot WorkSessionSnapshot
	if err := json.Unmarshal(body, &snapshot); err != nil {
		return WorkSessionSnapshot{}, err
	}
	switch snapshot.State {
	case workSessionActive, workSessionPaused, workSessionEnded:
	default:
		return WorkSessionSnapshot{}, fmt.Errorf("unknown work session state %q", snapshot.State)
	}
	if snapshot.EndProcesses == nil && agentlease.Agent.Protected() {
		snapshot.EndProcesses = new(bool) // its processes end only when the server says so
	}
	return snapshot, nil
}

func (r *WorkSessionRegistry) session(id string) *trackedWorkSession {
	s, ok := r.sessions[id]
	if !ok {
		s = &trackedWorkSession{
			state:       workSessionActive,
			stopResults: map[string]WorkSessionControlResult{},
			commands:    map[string][]uint64{},
			terminals:   map[string]terminalOwner{},
			processes:   map[int]OwnedSession{},
		}
		r.sessions[id] = s
	}
	return s
}

// forget drops an idle active session, whose state the server can give
// again. A paused one stays, so its fence and inventory outlive its work. An
// ended one stays to answer a resent End until workSessionEndedLimit newer
// ones push it out; dropped, it is fenced again by reading the server.
func (r *WorkSessionRegistry) forget(id string, s *trackedWorkSession) {
	if s.idle() && s.state == workSessionActive && s.retryExpiryAt.IsZero() {
		delete(r.sessions, id)
	}
	r.trimEnded()
}

// markEnded records that the session just reached ended. Call it under r.mu.
func (r *WorkSessionRegistry) markEnded(id string) {
	r.ended = append(r.ended, id)
	r.trimEnded()
}

// trimEnded drops the oldest ended sessions whose processes are torn down
// while more than workSessionEndedLimit are kept. It keeps the newest one,
// whose receipt a resent End may still ask for, even past the limit. Call
// it under r.mu.
func (r *WorkSessionRegistry) trimEnded() {
	excess := len(r.ended) - workSessionEndedLimit
	if excess <= 0 {
		return
	}
	newest := r.ended[len(r.ended)-1]
	kept := r.ended[:0]
	for _, id := range r.ended {
		s, ok := r.sessions[id]
		switch {
		case !ok || s.state != workSessionEnded:
			continue
		case excess > 0 && id != newest && s.idle() && !s.ending && s.endRunning == nil:
			delete(r.sessions, id)
			excess--
			continue
		}
		kept = append(kept, id)
	}
	clear(r.ended[len(kept):])
	r.ended = kept
}

// admit registers commandID under its Work Session when the session's
// applied state lets new work start, reading the server's control state
// first when the local state is unknown or behind the command's revision.
// The returned release unregisters the command.
func (r *WorkSessionRegistry) admit(ctx context.Context, ws protocol.WorkSession, commandID string) (func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.session(ws.ID)
	budget := sessionReadTimeout(r.expiredLocked(s) && ws.Revision == s.revision)
	waitCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	deadline, _ := waitCtx.Deadline()
	var readErr error
	for reads := 0; ; reads++ {
		s = r.session(ws.ID)
		if s.revision == ws.Revision && ws.ExpiresAt.After(s.expiresAt) && r.now().Before(ws.ExpiresAt) {
			if ws.ExpiresAt.After(s.deadlineHint) {
				s.deadlineHint = ws.ExpiresAt
				s.retryExpiryAt = time.Time{}
			}
			if reads == 0 && s.known && s.state == workSessionActive && r.now().Before(s.expiresAt) {
				s.expiresAt = ws.ExpiresAt
			}
		}
		err := r.admissible(s, ws)
		if err == nil {
			s.commands[commandID] = append(s.commands[commandID], ws.Revision)
			return sync.OnceFunc(func() { r.releaseWork(ws.ID, ownedKindCommand, commandID, ws.Revision) }), nil
		}
		behind := ws.Revision > s.revision
		expired := err == errWorkSessionExpired && r.expiredLocked(s)
		retry := !s.known || behind || (expired && !r.now().Before(s.retryExpiryAt))
		if reads == 2 || (reads > 0 && err == errWorkSessionPaused && !behind) || !retry || s.state == workSessionEnded || r.readState == nil || waitCtx.Err() != nil || !time.Now().Before(deadline) {
			r.forget(ws.ID, s)
			if behind && readErr != nil && err != errWorkSessionEnded {
				return nil, errWorkSessionStateUnknown
			}
			return nil, err
		}
		if readErr = r.readLocked(waitCtx, ws.ID, s, expired); readErr != nil {
			log.Warn().Err(readErr).Str("work_session_id", ws.ID).Msg("Could not read Work Session state during admission.")
		}
	}
}

// admissible decides under r.mu whether new work at ws may start.
func (r *WorkSessionRegistry) admissible(s *trackedWorkSession, ws protocol.WorkSession) error {
	switch {
	case s.state == workSessionEnded:
		return errWorkSessionEnded
	case !s.known:
		return errWorkSessionStateUnknown
	case s.state != workSessionActive:
		return errWorkSessionPaused
	case ws.Revision != s.revision:
		return errWorkSessionStale
	case r.expiredLocked(s), s.expiresAt.IsZero() && !ws.ExpiresAt.IsZero() && !r.now().Before(ws.ExpiresAt):
		return errWorkSessionExpired
	}
	return nil
}

func (r *WorkSessionRegistry) releaseWork(id, kind, key string, revision uint64) {
	r.actions.Lock()
	defer r.actions.Unlock()
	r.mu.Lock()
	commandID := key
	if s, ok := r.sessions[id]; ok {
		if kind == ownedKindTerminal {
			commandID = s.terminals[key].commandID
			delete(s.terminals, key)
		} else {
			admissions := s.commands[key]
			index := slices.Index(admissions, revision)
			if index < 0 {
				r.mu.Unlock()
				return
			}
			if len(admissions) > 1 {
				s.commands[key] = slices.Delete(admissions, index, index+1)
				r.mu.Unlock()
				return
			}
			delete(s.commands, key)
		}
	}
	r.mu.Unlock()
	r.adoptProcesses(id, kind, commandID)
	r.releaseIdle(id)
}

// releaseIdle drops the process sessions finished work left empty, then
// forgets the session when nothing of it remains.
func (r *WorkSessionRegistry) releaseIdle(id string) {
	r.pruneProcesses(id)
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sessions[id]; ok {
		s.retryIdleCleanup = s.retryIdleCleanup || s.state == workSessionActive && s.controlBusy()
		r.forget(id, s)
	}
}

// registerTerminal indexes an open terminal under its Work Session until
// the returned function is called.
func (r *WorkSessionRegistry) registerTerminalAt(ws protocol.WorkSession, terminalID, commandID string) func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.session(ws.ID).terminals[terminalID] = terminalOwner{commandID, ws.Revision}
	return func() {
		r.releaseWork(ws.ID, ownedKindTerminal, terminalID, ws.Revision)
	}
}

// inputAllowed reports whether terminal input of the session may reach its
// PTY. Input is dropped, never buffered, while it is not.
func (r *WorkSessionRegistry) inputAllowed(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok || !s.known || s.state != workSessionActive {
		return false
	}
	return s.expiresAt.IsZero() || r.now().Before(s.expiresAt)
}

func (r *WorkSessionRegistry) expiredLocked(s *trackedWorkSession) bool {
	return s != nil && s.known && s.state == workSessionActive && !s.expiresAt.IsZero() && !r.now().Before(s.expiresAt)
}

func (r *WorkSessionRegistry) refreshExpired(ctx context.Context, id string) error {
	return r.readControlState(ctx, id, true)
}

// reconcile reads the server's control state of one session and applies it.
func (r *WorkSessionRegistry) reconcile(ctx context.Context, id string) error {
	return r.readControlState(ctx, id, false)
}

func (r *WorkSessionRegistry) readControlState(ctx context.Context, id string, expiredOnly bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.readControlStateLocked(ctx, id, expiredOnly)
}

func (r *WorkSessionRegistry) readControlStateLocked(ctx context.Context, id string, expiredOnly bool) error {
	s := r.sessions[id]
	if expiredOnly && (!r.expiredLocked(s) || r.now().Before(s.retryExpiryAt)) {
		return nil
	}
	if r.readState == nil {
		return errWorkSessionStateUnknown
	}
	waitCtx, cancel := context.WithTimeout(ctx, sessionReadTimeout(expiredOnly))
	defer cancel()
	s = r.session(id)
	err := r.readLocked(waitCtx, id, s, expiredOnly)
	if (expiredOnly || waitCtx.Err() != nil) && r.sessions[id] == s {
		r.forget(id, s)
	}
	return err
}

func sessionReadTimeout(expiredOnly bool) time.Duration {
	if expiredOnly {
		return 2 * time.Second
	}
	return workSessionControlStateWait
}

// readLocked shares one bounded read and returns holding the registry lock.
func (r *WorkSessionRegistry) readLocked(ctx context.Context, id string, s *trackedWorkSession, expiredOnly bool) error {
	if s.reading == nil {
		r.startReadLocked(ctx, time.Now().Add(sessionReadTimeout(expiredOnly)), id, s, expiredOnly)
	}
	pending := s.reading
	s.readWaiters++
	r.mu.Unlock()
	select {
	case <-pending.done:
	case <-ctx.Done():
	}
	r.mu.Lock()
	s.readWaiters--
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return pending.err
}

func (r *WorkSessionRegistry) startReadLocked(ctx context.Context, deadline time.Time, id string, s *trackedWorkSession, expiredOnly bool) {
	pending := &workSessionRead{done: make(chan struct{})}
	s.reading = pending
	version, expiry, hint := s.controlVersion, s.expiresAt, s.deadlineHint
	readCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	safego.Go("work session state read", func() {
		defer cancel()
		err := errWorkSessionStateUnknown
		defer func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			pending.err = err
			s.reading = nil
			close(pending.done)
			if s.readWaiters == 0 && r.sessions[id] == s {
				r.forget(id, s)
			}
		}()
		err = r.fetchControlState(readCtx, id, s, version, expiry, hint, expiredOnly)
	}, nil)
}

func (r *WorkSessionRegistry) fetchControlState(ctx context.Context, id string, s *trackedWorkSession, version uint64, expiry, hint time.Time, expiredOnly bool) error {
	snapshot, err := r.readState(ctx, id)
	r.actions.Lock()
	defer r.actions.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessions[id] != s || s.controlVersion != version {
		if s.known {
			err = nil
		} else {
			err = errWorkSessionStale
		}
		return err
	}
	defer func() {
		if !r.expiredLocked(s) || s.deadlineHint.After(hint) {
			return
		}
		const cooldown = 5 * time.Second
		until := r.now().Add(cooldown)
		s.retryExpiryAt = until
		time.AfterFunc(cooldown, func() {
			defer safego.Recover("work session expiry cooldown", nil)
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.sessions[id] == s && s.retryExpiryAt.Equal(until) {
				s.retryExpiryAt = time.Time{}
				r.forget(id, s)
			}
		})
	}()
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return err
	}
	if s.state != workSessionEnded && uint64(snapshot.Revision) < s.revision && !s.known {
		err = errWorkSessionStale
		return err
	}
	if snapshot.State == workSessionActive && uint64(snapshot.Revision) == s.revision &&
		!s.expiresAt.Equal(expiry) && snapshot.ExpiresAt.Before(s.expiresAt) && !snapshot.ExpiresAt.IsZero() {
		snapshot.ExpiresAt = s.expiresAt
	}
	if expiredOnly && s.known && s.state == workSessionActive && snapshot.State == s.state && uint64(snapshot.Revision) == s.revision {
		s.expiresAt = snapshot.ExpiresAt
		return nil
	}
	r.applySnapshot(id, s, snapshot)
	return nil
}

// applySnapshot requires actions and mu.
func (r *WorkSessionRegistry) applySnapshot(id string, s *trackedWorkSession, snapshot WorkSessionSnapshot) {
	revision := uint64(snapshot.Revision)
	switch {
	case s.state == workSessionEnded:
		// A terminal fence is never lifted.
		if snapshot.State == workSessionEnded && revision >= s.revision {
			wasKeeping := s.keepProcesses
			newer := revision > s.revision
			s.known, s.conflicted = true, false
			s.keepProcesses = !snapshot.endsProcesses()
			s.controlVersion++
			if !s.keepProcesses {
				s.resumeOnExpiry = false
			} else if wasKeeping && newer && s.lastResult == nil && s.reconciledEnd == nil && !s.ending {
				s.resumeOnExpiry = true
			}
			if newer && s.lastResult == nil {
				s.revision = revision
				s.transitionID = ""
			}
			if s.keepProcesses && s.resumeOnExpiry {
				r.queueReconciledContinueLocked(id, s, s.revision)
			} else if wasKeeping && !s.keepProcesses && !s.ending {
				s.ending = true
				r.queueReconciledEndLocked(id, s)
			}
		}
	case revision < s.revision:
		// A control message applied a newer revision while the read was in flight.
	default:
		if revision != s.revision {
			s.deadlineHint = time.Time{}
		}
		if revision != s.revision || snapshot.State != s.state {
			s.transitionID = ""
			s.lastResult = nil
		}
		resumed := s.state == workSessionPaused && snapshot.State == workSessionActive
		s.resumeOnExpiry = snapshot.State == workSessionEnded && !snapshot.endsProcesses() &&
			(s.state == workSessionActive || s.state == workSessionPaused && revision > s.revision)
		sudoChanged := revision != s.revision || !s.expiresAt.Equal(snapshot.ExpiresAt)
		s.state, s.revision, s.expiresAt, s.known = snapshot.State, revision, snapshot.ExpiresAt, true
		s.retryExpiryAt = time.Time{}
		s.hasState = true
		s.conflicted = false
		if s.state != workSessionActive {
			s.startFence(true)
		}
		if s.state != workSessionActive || sudoChanged {
			s.fenceSudo()
		}
		s.keepProcesses = snapshot.State == workSessionEnded && !snapshot.endsProcesses()
		s.controlVersion++
		r.syncInventoryLoop(id, s)
		if resumed {
			// The Resume may have been missed; continue what a Stop suspended
			// now, as the Resume would have.
			r.queueReconciledContinueLocked(id, s, revision)
		}
		if s.state == workSessionEnded {
			// The End may have been missed; end the processes now rather
			// than when it is resent. A session the server ended without an
			// End to this host keeps its processes behind the fence. The
			// pending End keeps the session from being trimmed.
			ends := snapshot.endsProcesses()
			if ends {
				s.ending = true
			}
			r.markEnded(id)
			if ends {
				r.queueReconciledEndLocked(id, s)
			} else if s.resumeOnExpiry {
				r.queueReconciledContinueLocked(id, s, revision)
			}
		}
	}
}

func (r *WorkSessionRegistry) queueReconciledContinueLocked(id string, s *trackedWorkSession, revision uint64) {
	starts := s.startFence(false)
	attempts := s.invalidSudoAttempts()
	r.queueControlEffectLocked(id, s, func() {
		awaitProcessStarts(starts)
		awaitSudoAttempts(attempts)
		r.continueReconciled(id, s, revision)
	})
}

func (r *WorkSessionRegistry) queueReconciledEndLocked(id string, s *trackedWorkSession) {
	prior := s.endRunning
	running := make(chan struct{})
	s.endRunning = running
	starts := s.startFence(true)
	attempts := s.invalidSudoAttempts()
	r.queueControlEffectLocked(id, s, func() {
		if prior != nil {
			<-prior
		}
		awaitProcessStarts(starts)
		awaitSudoAttempts(attempts)
		r.endReconciled(id, s, running)
	})
}

// continueReconciled continues Stop-suspended groups only while the recovered
// Resume remains current, including one proved by an ended snapshot.
func (r *WorkSessionRegistry) continueReconciled(id string, s *trackedWorkSession, revision uint64) {
	r.mu.Lock()
	active := s.state == workSessionActive
	current := r.sessions[id] == s && s.revision == revision &&
		(active || s.state == workSessionEnded && s.keepProcesses && s.resumeOnExpiry)
	r.mu.Unlock()
	if !current {
		return
	}
	r.pruneProcesses(id)
	r.mu.Lock()
	owned := s.owned()
	r.mu.Unlock()
	if _, err := r.processes.Continue(id, owned); err != nil {
		log.Warn().Err(err).Str("work_session_id", id).Msg("Could not continue every stopped process of a reconciled work session.")
	}
	if active {
		r.reportInventory(id, false)
	}
}

// endReconciled ends the processes of a session reconciliation found ended,
// unless an End message ended them first.
func (r *WorkSessionRegistry) endReconciled(id string, s *trackedWorkSession, running chan struct{}) {
	r.mu.Lock()
	// Only an End's receipt proves the processes were ended.
	done := s.lastResult != nil && s.lastResult.State == workSessionEnded
	r.mu.Unlock()
	var effect ProcessEffect
	var err error
	if !done {
		effect, err = r.endProcesses(id, s)
		if err != nil && !errors.Is(err, errProcessControlUnsupported) {
			log.Warn().Err(err).Str("work_session_id", id).Msg("Could not end every process of an ended work session.")
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s.ending = false
	if !done {
		s.reconciledEnd = &effect
	}
	if s.endRunning == running {
		s.endRunning = nil
	}
	close(running)
	r.forget(id, s)
}

// endProcesses runs End on every process the session owns. A process
// session with a live member remains tracked until it exits.
// Call it without r.mu.
func (r *WorkSessionRegistry) endProcesses(id string, s *trackedWorkSession) (ProcessEffect, error) {
	r.pruneProcesses(id)
	r.mu.Lock()
	owned := s.owned()
	r.mu.Unlock()
	effect, err := r.processes.End(id, owned)
	r.pruneProcesses(id)
	return effect, err
}

// reconcileAll marks every tracked session unknown, which fences it, and
// reads each one's control state again. Call it on every reconnect of the
// control socket, which may have missed control messages.
func (r *WorkSessionRegistry) reconcileAll(ctx context.Context) {
	r.reconcileIDs(ctx, r.invalidateAll())
}

func (r *WorkSessionRegistry) stopWork() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
}

// invalidate fences the session until the server's state is read again.
func (s *trackedWorkSession) invalidate() {
	s.known = false
	s.startFence(true)
	s.fenceSudo()
	s.controlVersion++
}

func (r *WorkSessionRegistry) invalidateAll() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0, len(r.sessions))
	for id, s := range r.sessions {
		s.invalidate()
		ids = append(ids, id)
	}
	return ids
}

func (r *WorkSessionRegistry) reconcileIDs(ctx context.Context, ids []string) {
	for _, id := range ids {
		err := r.reconcile(ctx, id)
		if ctx.Err() == nil && (errors.Is(err, errWorkSessionStale) || errors.Is(err, context.Canceled)) {
			err = r.reconcile(ctx, id)
		}
		if err != nil {
			log.Warn().Err(err).Str("work_session_id", id).Msg("Could not read work session control state after reconnect; the session stays fenced.")
		} else {
			r.reportInventory(id, true)
		}
		r.mu.Lock()
		if s := r.sessions[id]; s != nil {
			r.retryCleanupLocked(id, s)
		}
		r.mu.Unlock()
	}
}

// retryCleanupLocked retries a cleanup that a control effect or state read
// held up, and keeps it pending while another one still runs.
func (r *WorkSessionRegistry) retryCleanupLocked(id string, s *trackedWorkSession) {
	if !s.retryIdleCleanup && s.state != workSessionEnded {
		return
	}
	s.retryIdleCleanup = s.retryIdleCleanup && s.state == workSessionActive && s.controlBusy()
	r.forget(id, s)
}

// handleControl waits for the effect of a submitted frame.
func (r *WorkSessionRegistry) handleControl(raw json.RawMessage) {
	if done := r.dispatchControl(raw); done != nil {
		<-done
	}
}

type workSessionEndReceipt struct {
	revision     uint64
	transitionID string
	result       WorkSessionControlResult
	ready        bool
}

// dispatchControl publishes a wire frame before returning to the reader.
// Effects for the same session follow the publication order.
func (r *WorkSessionRegistry) dispatchControl(raw json.RawMessage) <-chan struct{} {
	var msg workSessionControl
	if err := json.Unmarshal(raw, &msg); err != nil || protocol.ValidateWorkSessionID(msg.WorkSessionID) != nil {
		log.Warn().Msg("Invalid work session control message")
		return nil
	}
	if msg.Type == workSessionStopProcesses {
		msg.TransitionID = ""
	}
	// A protected agent keeps the IDs with the result, in memory and in the journal.
	if agentlease.Agent.Protected() && max(len(msg.TransitionID), len(msg.ActionID)) > maxCommandID {
		log.Warn().Str("type", msg.Type).Str("work_session_id", msg.WorkSessionID).Msg("Ignored a work session control with an oversized ID.")
		return nil
	}
	r.mu.Lock()
	posted, answered := r.answerRecordedLocked(msg)
	r.mu.Unlock()
	if answered {
		return posted
	}
	if msg.Type == workSessionStopProcesses && r.queueUnknownStop(msg) {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if msg.Type == workSessionStopProcesses {
		return r.dispatchStopLocked(msg)
	}
	target := controlTargetState[msg.Type]
	s := r.session(msg.WorkSessionID)
	if receipt := s.controlEnd; target == workSessionEnded && receipt != nil &&
		msg.ProtocolVersion == 1 && msg.State == workSessionEnded &&
		receipt.transitionID == msg.TransitionID && receipt.revision == uint64(msg.Revision) {
		return r.queueControlEffectLocked(msg.WorkSessionID, s, func() {
			if receipt.ready {
				r.postResult(receipt.result)
			}
		})
	}
	decided, ok, done := r.decideTransition(msg, s, target)
	fenced := !s.known || s.state != workSessionActive
	var end chan struct{}
	var receipt *workSessionEndReceipt
	if !done && target == workSessionEnded {
		end = s.endRunning
		receipt = &workSessionEndReceipt{revision: uint64(msg.Revision), transitionID: msg.TransitionID}
		s.controlEnd = receipt
	}
	starts := s.startFence(fenced)
	attempts := s.invalidSudoAttempts()
	return r.queueControlEffectLocked(msg.WorkSessionID, s, func() {
		awaitProcessStarts(starts)
		awaitSudoAttempts(attempts)
		if !done && target != workSessionEnded {
			r.mu.Lock()
			previous, same, _ := r.receiptLocked(msg)
			r.mu.Unlock()
			if same { // a copy that arrived while the first one was applied
				r.postResult(previous)
				return
			}
		}
		result, post := r.finishTransition(msg, s, target, decided, ok, done, fenced, end)
		if receipt != nil {
			receipt.result, receipt.ready = result, post
		}
		if !post {
			return
		}
		if !done {
			r.record(msg, result)
		}
		r.postResult(result)
		if result.TransitionID != "" && result.Error == "" && (result.State == workSessionPaused || result.State == workSessionActive) {
			r.reportInventory(msg.WorkSessionID, false)
		}
	})
}

func (r *WorkSessionRegistry) queueControlEffectLocked(id string, s *trackedWorkSession, effect func()) <-chan struct{} {
	prior := s.controlEffect
	done := make(chan struct{})
	s.controlEffect = done
	safego.Go("work session control effect", func() {
		defer func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			close(done)
			if r.sessions[id] == s && s.controlEffect == done {
				r.retryCleanupLocked(id, s)
			}
		}()
		if prior != nil {
			<-prior
		}
		effect()
	}, nil)
	return done
}

func (r *WorkSessionRegistry) dispatchStopLocked(msg workSessionControl) <-chan struct{} {
	if msg.ActionID == "" {
		return nil
	}
	result, done := r.decideStop(msg)
	s := r.sessions[msg.WorkSessionID]
	if s == nil {
		s = &trackedWorkSession{}
	}
	starts := s.startFence(!done)
	return r.queueControlEffectLocked(msg.WorkSessionID, s, func() {
		if done {
			r.postResult(result)
			return
		}
		r.mu.Lock()
		previous, seen := s.stopResults[msg.ActionID]
		r.mu.Unlock()
		if seen {
			r.postResult(previous)
			return
		}
		awaitProcessStarts(starts)
		r.finishStop(msg, s, workSessionPaused)
	})
}

func (r *WorkSessionRegistry) queueUnknownStop(msg workSessionControl) bool {
	if msg.ProtocolVersion != 1 || msg.ActionID == "" {
		return false
	}
	r.mu.Lock()
	s := r.sessions[msg.WorkSessionID]
	if s == nil || s.known {
		r.mu.Unlock()
		return false
	}
	if s.stopPending == nil {
		s.stopPending = map[string]struct{}{}
	}
	_, pending := s.stopPending[msg.ActionID]
	s.stopPending[msg.ActionID] = struct{}{}
	r.mu.Unlock()
	if !pending {
		go func() {
			defer func() {
				r.mu.Lock()
				delete(s.stopPending, msg.ActionID)
				r.mu.Unlock()
			}()
			ctx, cancel := context.WithTimeout(context.Background(), workSessionControlStateWait)
			defer cancel()
			if err := r.reconcile(ctx, msg.WorkSessionID); err != nil {
				return
			}
			r.actions.Lock()
			defer r.actions.Unlock()
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.sessions[msg.WorkSessionID] == s && s.known {
				r.dispatchStopLocked(msg)
			}
		}()
	}
	return true
}

func (r *WorkSessionRegistry) newResult(msg workSessionControl, state, result string) WorkSessionControlResult {
	return WorkSessionControlResult{
		Type:          "work_session_control_result",
		WorkSessionID: msg.WorkSessionID,
		TransitionID:  msg.TransitionID,
		ActionID:      msg.ActionID,
		Revision:      msg.Revision,
		State:         state,
		Result:        result,
		ObservedAt:    r.now().UTC().Format(time.RFC3339Nano),
		Survivors:     []WorkSessionSurvivor{},
	}
}

func (r *WorkSessionRegistry) finishTransition(msg workSessionControl, s *trackedWorkSession, target string, decided WorkSessionControlResult, ok, done, fenced bool, running chan struct{}) (WorkSessionControlResult, bool) {
	inputInFlight := false
	if fenced {
		// Wait, outside r.actions, for terminal input checked before the
		// fence: each holder gives the fence back within
		// terminalInputWriteTimeout, but a write it started may still not
		// have returned.
		s.input.Lock()
		inputInFlight = s.inputWrites.Load() > 0
		s.input.Unlock()
	}
	if done {
		return decided, ok
	}

	var effect ProcessEffect
	var err error
	switch target {
	case workSessionActive:
		r.pruneProcesses(msg.WorkSessionID)
		r.mu.Lock()
		owned := s.owned()
		r.mu.Unlock()
		effect, err = r.processes.Continue(msg.WorkSessionID, owned)
	case workSessionEnded:
		effect, err = r.endProcesses(msg.WorkSessionID, s)
		// A pending write can return while the processes end, as it does
		// once the terminal closes. The ended state keeps new writes from
		// starting after the input lock is released, so the count only
		// falls and a second sample can clear input_in_flight.
		inputInFlight = inputInFlight && s.inputWrites.Load() > 0
	}
	if inputInFlight {
		err = errors.Join(err, errInputInFlight)
	}
	result := r.processResult(msg, target, effect, err)

	r.mu.Lock()
	if target == workSessionEnded && s.reconciledEnd != nil {
		// The processes were ended when reconciliation found the session
		// ended; this End reached only what was left.
		result.AffectedTrees += s.reconciledEnd.AffectedTrees
		s.reconciledEnd = nil
	}
	// A transition a newer state replaced while it ran does not answer for
	// the session; an End answers for any ended session.
	if s.state == target && (target == workSessionEnded || s.transitionID == msg.TransitionID) {
		s.lastResult = &result
	}
	if running != nil {
		if s.endRunning == running {
			s.endRunning = nil
		}
		close(running)
	}
	if target == workSessionEnded {
		r.forget(msg.WorkSessionID, s)
	}
	r.mu.Unlock()
	return result, true
}

// processErrorCode is the short error code of a process action's result.
// The detail goes to the log: the result's error is a code, not a message.
func processErrorCode(msg workSessionControl, err error) string {
	if err == nil || errors.Is(err, errProcessControlUnsupported) {
		return ""
	}
	log.Warn().Err(err).Str("work_session_id", msg.WorkSessionID).Str("type", msg.Type).Msg("A work session process action did not reach its full effect.")
	// Processes left running outrank input left in flight: survivors are
	// listed in the receipt only under their own code.
	if errors.Is(err, errProcessSurvivors) {
		return errorCodeSurvivors
	}
	if errors.Is(err, errInputInFlight) {
		return errorCodeInputInFlight
	}
	return errorCodeProcessControl
}

func (r *WorkSessionRegistry) processResult(msg workSessionControl, state string, effect ProcessEffect, err error) WorkSessionControlResult {
	result := r.newResult(msg, state, processResult(err))
	result.AffectedTrees = effect.AffectedTrees
	if effect.Survivors != nil {
		result.Survivors = effect.Survivors
	}
	result.Error = processErrorCode(msg, err)
	return result
}

// decideTransition checks msg against the applied state under r.mu. It
// returns done with the result to post, or applies the target state and
// returns not done when the process action is still to run.
func (r *WorkSessionRegistry) decideTransition(msg workSessionControl, s *trackedWorkSession, target string) (WorkSessionControlResult, bool, bool) {
	revision := uint64(msg.Revision)
	if msg.ProtocolVersion != 1 || msg.TransitionID == "" || msg.State != target {
		result := r.newResult(msg, s.state, controlResultUnsupported)
		result.Error = "invalid_message"
		r.forget(msg.WorkSessionID, s)
		return result, true, true
	}
	end := target == workSessionEnded

	switch {
	case revision < s.revision && !end:
		log.Debug().Str("work_session_id", msg.WorkSessionID).Uint64("revision", revision).Msg("Ignored a work session control older than the applied revision")
		r.forget(msg.WorkSessionID, s)
		return WorkSessionControlResult{}, false, true
	case s.lastResult != nil && revision == uint64(s.lastResult.Revision) && s.transitionID == msg.TransitionID && s.state == target:
		return *s.lastResult, true, true
	case end && s.state == workSessionEnded && s.lastResult != nil && revision == uint64(s.lastResult.Revision) &&
		s.lastResult.TransitionID == msg.TransitionID && s.lastResult.State == workSessionEnded:
		// A newer ended snapshot may have replaced the applied transition
		// while this End was ending processes; its receipt still answers it.
		return *s.lastResult, true, true
	case revision == s.revision && (s.conflicted || (s.known || s.hasState) && (s.state != target || s.transitionID != "" && s.transitionID != msg.TransitionID)):
		// One revision with two payloads: apply neither, and read the server
		// before starting anything more.
		s.invalidate()
		s.conflicted = true
		result := r.newResult(msg, s.state, controlResultFailed)
		result.Error = "conflict"
		return result, true, true
	case s.state == workSessionEnded && !end:
		result := r.newResult(msg, s.state, controlResultFailed)
		result.Error = "ended"
		return result, true, true
	}

	// A session without an expiry carries none. An End is applied whatever
	// its expiry says, and so is a Pause, which only fences.
	expiresAt := s.expiresAt
	if msg.ExpiresAt == "" {
		expiresAt = time.Time{}
	} else if parsed, err := time.Parse(time.RFC3339Nano, msg.ExpiresAt); err == nil {
		expiresAt = parsed
	} else if target == workSessionActive {
		result := r.newResult(msg, s.state, controlResultFailed)
		result.Error = "invalid_message"
		return result, true, true
	}
	newlyEnded := end && s.state != workSessionEnded
	sudoChanged := revision > s.revision || !s.expiresAt.Equal(expiresAt)
	if revision > s.revision {
		s.deadlineHint = time.Time{}
	}
	s.state, s.revision, s.expiresAt, s.known, s.transitionID = target, max(s.revision, revision), expiresAt, true, msg.TransitionID
	s.retryExpiryAt = time.Time{}
	s.hasState = true
	s.conflicted = false
	if target != workSessionActive || sudoChanged {
		s.fenceSudo()
	}
	if end {
		s.keepProcesses = false
		s.resumeOnExpiry = false
	}
	s.controlVersion++
	if end {
		// Held before markEnded can trim, so retention keeps the session
		// whose End is about to run.
		s.endRunning = make(chan struct{})
	}
	if newlyEnded {
		r.markEnded(msg.WorkSessionID)
	}
	s.lastResult = nil
	r.syncInventoryLoop(msg.WorkSessionID, s)
	return WorkSessionControlResult{}, false, false
}

// handleStop applies a person's Stop to a session paused at its revision
// and reports the inventory it left.
func (r *WorkSessionRegistry) finishStop(msg workSessionControl, s *trackedWorkSession, state string) {
	r.pruneProcesses(msg.WorkSessionID)
	r.mu.Lock()
	owned := s.ownedThrough(uint64(msg.Revision))
	r.mu.Unlock()
	effect, err := r.processes.Stop(msg.WorkSessionID, owned)
	result := r.processResult(msg, state, effect, err)

	r.mu.Lock()
	s.stopResults[msg.ActionID] = result
	r.mu.Unlock()
	r.record(msg, result)
	r.postResult(result)
	r.reportInventory(msg.WorkSessionID, true)
}

// decideStop returns done with the result to post when the Stop is a
// duplicate or stale, under r.mu.
func (r *WorkSessionRegistry) decideStop(msg workSessionControl) (WorkSessionControlResult, bool) {
	s, ok := r.sessions[msg.WorkSessionID]
	state := workSessionActive
	if ok {
		state = s.state
	}
	if msg.ProtocolVersion != 1 {
		result := r.newResult(msg, state, controlResultUnsupported)
		result.Error = "invalid_message"
		return result, true
	}
	if ok {
		if previous, seen := s.stopResults[msg.ActionID]; seen {
			return previous, true
		}
	}
	if !ok || !s.known || s.state != workSessionPaused || s.revision != uint64(msg.Revision) {
		// An untracked session has applied no control: it reports the
		// state a session starts in.
		result := r.newResult(msg, state, controlResultFailed)
		result.Error = "stale"
		return result, true
	}
	return WorkSessionControlResult{}, false
}

func processResult(err error) string {
	switch {
	case err == nil:
		return controlResultConfirmed
	case errors.Is(err, errProcessControlUnsupported):
		return controlResultUnsupported
	default:
		return controlResultFailed
	}
}

// trackProcess records a process session a command or terminal of the
// session started, so its children stay owned after the command finishes.
func (r *WorkSessionRegistry) trackProcessAt(ws protocol.WorkSession, kind, commandID string, pid int) {
	if pid <= 1 {
		return
	}
	started, err := r.processStart(pid)
	session := OwnedSession{revision: ws.Revision, Kind: kind, CommandID: commandID, SID: pid, StartedAt: started, missing: missingAtRegistration(err)}
	if !session.missing {
		pinSession(session)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.session(ws.ID).processes[pid] = session
}

// missingAtRegistration excludes an exit seen only through a failed read (EIO):
// the leader may have left children, so End must still check the session.
func missingAtRegistration(err error) bool {
	return processGone(err) && !errors.Is(err, syscall.EIO)
}

// adoptProcesses takes in what the finished command or terminal commandID
// left in the process sessions it led. Call it once that work has finished.
func (r *WorkSessionRegistry) adoptProcesses(id, kind, commandID string) {
	r.mu.Lock()
	s, ok := r.sessions[id]
	var finished []OwnedSession
	if ok {
		for _, session := range s.processes {
			if session.Kind == kind && session.CommandID == commandID {
				finished = append(finished, session)
			}
		}
	}
	r.mu.Unlock()
	for _, session := range finished {
		adoptSession(session)
	}
}

// pruneProcesses drops the owned process sessions that no longer have a
// live member. It reads the process table without r.mu.
func (r *WorkSessionRegistry) pruneProcesses(id string) {
	r.mu.Lock()
	s, ok := r.sessions[id]
	if !ok || len(s.processes) == 0 {
		r.mu.Unlock()
		return
	}
	candidates := s.owned().Sessions
	r.mu.Unlock()

	var dead []OwnedSession
	for _, process := range candidates {
		var alive bool
		if r.sessionStatus != nil {
			var err error
			alive, err = r.sessionStatus(process)
			if err != nil {
				continue
			}
		} else {
			alive = r.sessionAlive(process)
		}
		if !alive {
			dead = append(dead, process)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sessions[id]; ok {
		for _, process := range dead {
			if s.processes[process.SID] == process {
				delete(s.processes, process.SID)
				unpinSession(process)
			}
		}
	}
}

// syncInventoryLoop reports paused sessions and checks ended sessions until
// their owned work is gone. Call it under r.mu.
func (r *WorkSessionRegistry) syncInventoryLoop(id string, s *trackedWorkSession) {
	needed := s.state == workSessionPaused && r.postInventory != nil || s.state == workSessionEnded && !s.idle()
	switch {
	case needed && s.stopInventory == nil:
		stop := make(chan struct{})
		s.stopInventory = stop
		go r.runInventoryLoop(id, stop)
	case !needed && s.stopInventory != nil:
		close(s.stopInventory)
		s.stopInventory = nil
	}
}

func (r *WorkSessionRegistry) runInventoryLoop(id string, stop <-chan struct{}) {
	ticker := time.NewTicker(r.inventoryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if !r.refreshInventoryLoop(id, stop) {
				return
			}
		}
	}
}

func (r *WorkSessionRegistry) refreshInventoryLoop(id string, stop <-chan struct{}) bool {
	r.mu.Lock()
	s, ok := r.sessions[id]
	if !ok || s.stopInventory != stop {
		r.mu.Unlock()
		return false
	}
	ended := s.state == workSessionEnded
	r.mu.Unlock()
	if ended {
		r.pruneProcesses(id)
	} else {
		r.reportInventory(id, true)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessions[id] != s || s.stopInventory != stop {
		return false
	}
	r.syncInventoryLoop(id, s)
	if s.state == workSessionEnded {
		r.forget(id, s)
	}
	return r.sessions[id] == s && s.stopInventory == stop
}

// reportInventory posts the processes the session owns. With whilePaused it
// posts only when the session is still paused at the revision it read.
func (r *WorkSessionRegistry) reportInventory(id string, whilePaused bool) {
	if r.postInventory == nil {
		return
	}
	lister, ok := r.processes.(processInventory)
	if !ok {
		return
	}
	r.reports.Lock()
	defer r.reports.Unlock()

	r.pruneProcesses(id)
	r.mu.Lock()
	s, ok := r.sessions[id]
	if !ok || whilePaused && s.state != workSessionPaused {
		r.mu.Unlock()
		return
	}
	owned, revision := s.owned(), s.revision
	r.mu.Unlock()

	processes, err := lister.Inventory(owned)
	if err != nil {
		log.Warn().Err(err).Str("work_session_id", id).Msg("Could not list the processes of a work session.")
		return
	}

	r.mu.Lock()
	current, ok := r.sessions[id]
	stillPaused := ok && current.state == workSessionPaused && current.revision == revision
	r.mu.Unlock()
	if whilePaused && !stillPaused {
		return
	}

	inventory := WorkSessionProcessInventory{
		WorkSessionID: id,
		Revision:      protocol.Uint64String(revision),
		ObservedAt:    r.now().UTC().Format(time.RFC3339Nano),
		Processes:     processes,
	}
	if len(inventory.Processes) > workSessionInventoryLimit {
		inventory.Processes, inventory.Truncated = inventory.Processes[:workSessionInventoryLimit], true
	}
	r.postInventory(inventory)
}

// workSessionBinding ties work running in a context to its Work Session.
type workSessionBinding struct {
	registry    *WorkSessionRegistry
	attribution protocol.WorkSession
}

// fenceSudo cancels approval requests from the previous active interval.
func (s *trackedWorkSession) fenceSudo() {
	if s.cancelSudo != nil {
		s.cancelSudo()
		s.sudoContext, s.cancelSudo = nil, nil
	}
}

func awaitSudoAttempts(attempts []*sudoAffirmativeAttempt) {
	for _, attempt := range attempts {
		<-attempt.settled
	}
}

func (s *trackedWorkSession) invalidSudoAttempts() []*sudoAffirmativeAttempt {
	var attempts []*sudoAffirmativeAttempt
	for attempt, fence := range s.sudoAttempts {
		if fence.Err() != nil {
			attempts = append(attempts, attempt)
		}
	}
	return attempts
}

func (b *workSessionBinding) registerSudoAttempt(fence context.Context, attempt *sudoAffirmativeAttempt) (time.Time, func(), bool) {
	r := b.registry
	_ = r.refreshExpired(fence, b.attribution.ID)
	r.mu.Lock()
	defer r.mu.Unlock()
	session := b.activeSessionLocked()
	if session == nil || session.sudoContext != fence || fence.Err() != nil {
		return time.Time{}, func() {}, false
	}
	if session.sudoAttempts == nil {
		session.sudoAttempts = make(map[*sudoAffirmativeAttempt]context.Context)
	}
	session.sudoAttempts[attempt] = fence
	return session.expiresAt, func() {
		r.mu.Lock()
		delete(session.sudoAttempts, attempt)
		r.mu.Unlock()
	}, true
}

func (b *workSessionBinding) activeSessionLocked() *trackedWorkSession {
	r := b.registry
	s := r.sessions[b.attribution.ID]
	if s == nil || !s.known || s.state != workSessionActive ||
		!s.expiresAt.IsZero() && !r.now().Before(s.expiresAt) {
		return nil
	}
	return s
}

// arrivalSessionLocked returns with the registry locked, even when a refresh
// released it and a control transition invalidated the arriving request.
func (b *workSessionBinding) arrivalSessionLocked() *trackedWorkSession {
	r := b.registry
	s := r.sessions[b.attribution.ID]
	if !r.expiredLocked(s) {
		return b.activeSessionLocked()
	}
	version := s.controlVersion
	_ = r.readControlStateLocked(context.Background(), b.attribution.ID, true)
	if r.sessions[b.attribution.ID] != s || s.controlVersion != version {
		return nil
	}
	return b.activeSessionLocked()
}

func (b *workSessionBinding) sudoFence() context.Context {
	r := b.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	s := b.arrivalSessionLocked()
	if s == nil {
		return nil
	}
	if s.sudoContext == nil {
		s.sudoContext, s.cancelSudo = context.WithCancel(context.Background())
	}
	return s.sudoContext
}

type workSessionKey struct{}

func withWorkSession(ctx context.Context, binding *workSessionBinding) context.Context {
	return context.WithValue(ctx, workSessionKey{}, binding)
}

// workSessionFromContext returns the Work Session the context's command was
// admitted under, or nil for session-less work.
func workSessionFromContext(ctx context.Context) *workSessionBinding {
	binding, _ := ctx.Value(workSessionKey{}).(*workSessionBinding)
	return binding
}

// inputAllowed is nil-safe: session-less terminals always take input.
func (b *workSessionBinding) inputAllowed() bool {
	if b == nil {
		return true
	}
	r := b.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.stopped && b.arrivalSessionLocked() != nil
}

func (b *workSessionBinding) inputToken() (terminalInputToken, bool) {
	if b == nil {
		return terminalInputToken{}, true
	}
	r := b.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.sessions[b.attribution.ID]
	if r.stopped || s == nil || !s.known || s.state != workSessionActive {
		return terminalInputToken{}, false
	}
	return terminalInputToken{s, s.controlVersion}, true
}

// inputWriteStarted counts a terminal write the caller starts while holding
// the input fence, until the returned function reports it returned.
func (s *trackedWorkSession) inputWriteStarted() func() {
	s.inputWrites.Add(1)
	return sync.OnceFunc(func() { s.inputWrites.Add(-1) })
}

// beginInput holds the session's input fence and reports whether input
// tagged with token may be written now. Call release once the write is done.
func (b *workSessionBinding) beginInput(ctx context.Context, token terminalInputToken) (release func(), allowed bool) {
	if b == nil {
		return func() {}, true
	}
	r := b.registry
	s := token.session
	if s == nil {
		return func() {}, false
	}
	_ = r.refreshExpired(ctx, b.attribution.ID)
	s.input.RLock()
	r.mu.Lock()
	allowed = !r.stopped && ctx.Err() == nil && r.sessions[b.attribution.ID] == s && s.controlVersion == token.version && s.known && s.state == workSessionActive &&
		(s.expiresAt.IsZero() || r.now().Before(s.expiresAt))
	r.mu.Unlock()
	if !allowed {
		s.input.RUnlock()
		return func() {}, false
	}
	return s.input.RUnlock, true
}

func (b *workSessionBinding) beginProcessStart() (func(), error) {
	if b == nil {
		return func() {}, nil
	}
	r := b.registry
	_ = r.refreshExpired(context.Background(), b.attribution.ID)
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.sessions[b.attribution.ID]
	var err error
	switch {
	case s == nil, r.stopped:
		err = errWorkSessionStateUnknown
	case s.known && s.state == workSessionPaused:
		err = errWorkSessionPaused
	default:
		err = r.admissible(s, b.attribution)
	}
	if err != nil {
		return nil, err
	}
	if s.starts == nil {
		s.starts = &processStartBatch{done: make(chan struct{})}
	}
	batch := s.starts
	batch.count++
	return sync.OnceFunc(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		batch.count--
		if batch.count == 0 {
			if s.starts == batch {
				s.starts = nil
			}
			close(batch.done)
		}
	}), nil
}

// trackTerminalProcess is nil-safe and records the process session of a
// terminal's shell.
func (b *workSessionBinding) trackTerminalProcess(commandID string, pid int) {
	if b != nil {
		b.registry.trackProcessAt(b.attribution, ownedKindTerminal, commandID, pid)
	}
}

// registerTerminal is nil-safe and returns a no-op for session-less terminals.
func (b *workSessionBinding) registerTerminal(terminalID, commandID string) func() {
	if b == nil {
		return func() {}
	}
	return b.registry.registerTerminalAt(b.attribution, terminalID, commandID)
}
