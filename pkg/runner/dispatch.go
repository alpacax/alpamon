package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/rs/zerolog/log"
)

// DispatchJournal remembers across restarts what a protected installation
// accepted. pkg/db implements it.
type DispatchJournal interface {
	// AcceptCommand records a command before it starts. It reports false when the
	// command was accepted before, by this process or an earlier one.
	AcceptCommand(ctx context.Context, commandID, connectionID string) (accepted bool, err error)
	// Receipts returns the saved results of Work Session controls by receipt ID.
	Receipts(ctx context.Context) (map[string][]byte, error)
	// SaveReceipt keeps the first result saved under id.
	SaveReceipt(ctx context.Context, id string, result []byte) error
}

const (
	// journalWait bounds one use of the journal.
	journalWait = 5 * time.Second
	// receiptRetention outlasts the seven days for which Alpacon resends an End.
	receiptRetention = 8 * 24 * time.Hour
)

var (
	errGrantEnded = errors.New("the connection that delivered the command ended before it started")
	errNoJournal  = errors.New("no journal")
)

// SetDispatchJournal gives a protected installation its journal, without which it
// starts no command. Call it before RunForever.
func (wc *WebsocketClient) SetDispatchJournal(journal DispatchJournal) {
	wc.journal = journal
	wc.workSessions.useJournal(journal)
}

// meantForAgent reports whether the work in the named member of message is meant
// for the connection that delivered it, under grant. Nothing answers a message
// that is not: its record belongs to another installation or connection.
func meantForAgent(grant *agentlease.Grant, message []byte, member, kind, id string) bool {
	err := grant.CheckTarget(message, member)
	if err != nil {
		log.Warn().Err(err).Str("type", kind).Str("id", id).Msg("Refused a message that is not meant for this connection.")
	}
	return err == nil
}

// acceptCommand records a command before anything else happens to it. A repeated
// command is ignored without an answer: only its first delivery may report on it.
// Only the goroutine that handles messages calls it.
func (wc *WebsocketClient) acceptCommand(id string) (ignore bool, err error) {
	if wc.deliveredUnder == nil {
		return false, nil
	}
	if id == "" {
		log.Warn().Msg("Ignored a command without an ID.")
		return true, nil
	}
	_, repeated := wc.unrecorded[id]
	if !repeated {
		repeated, err = journalCommand(wc.journal, wc.deliveredUnder, id)
	}
	if repeated || err != nil && wc.cancellations.running(id) {
		log.Warn().Str("command_id", id).Msg("Ignored a repeated command.")
		return true, nil
	}
	if err != nil {
		// Alpacon will hear that it did not start, so it must not start later.
		if wc.unrecorded == nil {
			wc.unrecorded = make(map[string]struct{})
		}
		wc.unrecorded[id] = struct{}{}
	}
	return false, err
}

func journalCommand(journal DispatchJournal, grant *agentlease.Grant, id string) (repeated bool, err error) {
	err = errNoJournal
	if journal != nil {
		ctx, cancel := context.WithTimeout(context.Background(), journalWait)
		defer cancel()
		var accepted bool
		if accepted, err = journal.AcceptCommand(ctx, id, grant.Connection()); err == nil {
			return !accepted, nil
		}
	}
	log.Error().Err(err).Str("command_id", id).Msg("Could not record a command, so it does not start.")
	return false, errors.New("not started: the agent could not record the command")
}

// startWhileLive checks the grant again right before the first process of a
// command starts. A command that has started runs to its end.
func startWhileLive(ctx context.Context, grant *agentlease.Grant) context.Context {
	if grant == nil {
		return ctx
	}
	guard := common.ProcessStartGuardFromContext(ctx)
	var started atomic.Bool
	return common.WithProcessStartGuard(ctx, func() (func(), error) {
		release := func() {}
		if guard != nil {
			var err error
			if release, err = guard(); err != nil {
				return nil, err
			}
		}
		if !started.Load() && !grant.Live() {
			release()
			return nil, errGrantEnded
		}
		started.Store(true)
		return release, nil
	})
}

// useJournal loads the results that answer a repeated control. A journal that
// cannot be read or written costs only that memory, never a control.
func (r *WorkSessionRegistry) useJournal(journal DispatchJournal) {
	ctx, cancel := context.WithTimeout(context.Background(), journalWait)
	defer cancel()
	saved, err := journal.Receipts(ctx)
	if err != nil {
		log.Error().Err(err).Msg("Could not read the results of earlier work session controls.")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.journal, r.receipts = journal, make(map[string]WorkSessionControlResult, len(saved))
	for id, raw := range saved {
		var result WorkSessionControlResult
		if err := json.Unmarshal(raw, &result); err != nil {
			log.Error().Err(err).Msg("Could not read the result of an earlier work session control.")
			continue
		}
		r.receipts[id] = result
	}
}

// installationKey starts every receipt ID, so that a copied journal does not
// answer for another installation.
func (r *WorkSessionRegistry) installationKey(msg workSessionControl) string {
	return r.serverID + "/" + msg.HostGeneration + "/"
}

func (r *WorkSessionRegistry) receiptID(msg workSessionControl) string {
	if msg.Type == workSessionStopProcesses {
		return r.installationKey(msg) + "stop/" + msg.ActionID
	}
	return r.installationKey(msg) + fmt.Sprintf("%s/%d", msg.WorkSessionID, msg.Revision)
}

// receiptLocked returns the recorded result of the action that msg asks for.
func (r *WorkSessionRegistry) receiptLocked(msg workSessionControl) (previous WorkSessionControlResult, same, found bool) {
	previous, found = r.receipts[r.receiptID(msg)]
	same = found && previous.WorkSessionID == msg.WorkSessionID && previous.Revision == msg.Revision &&
		previous.TransitionID == msg.TransitionID && (msg.Type == workSessionStopProcesses || previous.State == msg.State)
	return previous, same, found
}

// answerRecordedLocked answers a control that has a recorded result, without
// applying it again.
func (r *WorkSessionRegistry) answerRecordedLocked(msg workSessionControl) (done <-chan struct{}, answered bool) {
	if len(r.receipts) == 0 || msg.ProtocolVersion != 1 || msg.TransitionID == "" && msg.ActionID == "" {
		return nil, false
	}
	result, same, found := r.receiptLocked(msg)
	s := r.sessions[msg.WorkSessionID]
	if !found {
		if r.supersededLocked(msg) {
			log.Debug().Str("work_session_id", msg.WorkSessionID).Uint64("revision", uint64(msg.Revision)).Msg("Ignored a work session control older than a recorded one")
			return nil, true
		}
		return nil, false
	}
	if !same {
		state := workSessionActive
		if s != nil {
			state = s.state
		}
		result = r.newResult(msg, state, controlResultFailed)
		result.Error = "conflict"
	}
	if s != nil && (!same || s.revision < uint64(msg.Revision)) {
		s.invalidate() // its state is not what the server means; read it before anything starts
	}
	posted := make(chan struct{})
	safego.Go("work session control receipt", func() {
		defer close(posted)
		r.postResult(result)
	}, nil)
	return posted, true
}

// supersededLocked reports whether a newer transition of the session was applied
// before a restart. An End counts whatever came after it.
func (r *WorkSessionRegistry) supersededLocked(msg workSessionControl) bool {
	if msg.Type == workSessionStopProcesses || controlTargetState[msg.Type] == workSessionEnded {
		return false
	}
	for id, receipt := range r.receipts {
		if receipt.WorkSessionID == msg.WorkSessionID && receipt.TransitionID != "" && receipt.Revision > msg.Revision &&
			strings.HasPrefix(id, r.installationKey(msg)) {
			return true
		}
	}
	return false
}

// record keeps what a control reached. The effect is done, so a failure here is
// only logged.
func (r *WorkSessionRegistry) record(msg workSessionControl, result WorkSessionControlResult) {
	id := r.receiptID(msg)
	r.mu.Lock()
	if r.receipts == nil {
		r.mu.Unlock()
		return
	}
	oldest := r.now().Add(-receiptRetention)
	for id, receipt := range r.receipts {
		if observed, err := time.Parse(time.RFC3339Nano, receipt.ObservedAt); err != nil || observed.Before(oldest) {
			delete(r.receipts, id)
		}
	}
	r.receipts[id] = result
	journal := r.journal
	r.mu.Unlock()

	raw, err := json.Marshal(result)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), journalWait)
		defer cancel()
		err = journal.SaveReceipt(ctx, id, raw)
	}
	if err != nil {
		log.Error().Err(err).Str("work_session_id", msg.WorkSessionID).Msg("Could not record the result of a work session control.")
	}
}
