package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync/atomic"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/rs/zerolog/log"
)

// DispatchJournal remembers across restarts what a protected installation
// accepted. pkg/db implements it. A call may take as long as another user of the
// database holds it, so nothing that must go on waits for one without a limit.
type DispatchJournal interface {
	// KnowsCommand reports whether a command was accepted before, by this process or
	// an earlier one. It works while another writer holds the database. The error is an
	// fs.ErrNotExist if the journal has no table, so that no command was ever accepted.
	KnowsCommand(commandID string) (bool, error)
	// AcceptCommand records a command before it starts. It reports false when the
	// command was accepted before.
	AcceptCommand(commandID, connectionID string) (accepted bool, err error)
	// Receipts returns the saved results of Work Session controls by receipt ID.
	Receipts() (map[string][]byte, error)
	// SaveReceipt keeps the first result saved under id.
	SaveReceipt(id string, result []byte) error
}

const (
	// journalWait bounds the wait for one use of the journal.
	journalWait = 5 * time.Second
	// receiptRetention outlasts the seven days for which Alpacon resends an End.
	receiptRetention = 8 * 24 * time.Hour
)

var (
	errGrantEnded = agentlease.ErrEnded
	errNoJournal  = errors.New("no journal")
	errSlow       = errors.New("the journal is slow")
	// errNotRecorded is what Alpacon hears about a command that cannot be recorded.
	errNotRecorded = errors.New("not started: the agent could not record the command")
	// errNoRecord is what it hears while the journal has no table.
	errNoRecord = errors.New("no command record, not started: see the log of the agent")
)

// SetDispatchJournal gives a protected installation its journal, without which it
// starts no command. Call it before RunForever.
func (wc *WebsocketClient) SetDispatchJournal(journal DispatchJournal) {
	wc.journal = journal
	wc.workSessions.useJournal(journal)
	if _, err := wc.knowsCommand(""); errors.Is(err, fs.ErrNotExist) {
		log.Error().Err(err).Msg("The agent has no command record, so it starts no command. " +
			"Check that the disk of its database has free space and is writable, then restart Alpamon.")
	}
}

// meantForAgent reports whether the work in the named member of message is meant
// for the connection that delivered it, under grant. Nothing answers a message
// that is not: its record belongs to another installation or connection.
func meantForAgent(grant *agentlease.Grant, message []byte, member, kind, id string) bool {
	err := grant.CheckTarget(message, member)
	if err != nil {
		log.Warn().Err(err).Str("type", kind).Str("id", protocol.Preview(id)).Msg("Refused a message that is not meant for this connection.")
	}
	return err == nil
}

// acceptCommand records a command before anything else happens to it.
func (wc *WebsocketClient) acceptCommand(id string) (ignore bool, err error) {
	if wc.deliveredUnder == nil {
		return false, nil
	}
	if id == "" || len(id) > maxCommandID {
		log.Warn().Str("command_id", protocol.Preview(id)).Int("size", len(id)).Msg("Ignored a command without a valid ID.")
		return true, nil
	}
	return wc.journalCommand(wc.deliveredUnder, id)
}

// journalCommand records a command that a live grant delivered. Nothing about the
// command may be sent before. A repeated command is ignored without an answer: only
// its first delivery may report on it.
//
// When the lookup fails, the agent cannot tell whether the command already ran, and a
// failure could contradict its real result. So it only logs an error, and Alpacon ends
// the command itself. A command that is known to be new but cannot be recorded, or that
// arrives while the journal has no table, has no result yet: it fails with an answer.
func (wc *WebsocketClient) journalCommand(grant *agentlease.Grant, id string) (ignore bool, err error) {
	known, err := wc.knowsCommand(id)
	if errors.Is(err, fs.ErrNotExist) {
		log.Error().Err(err).Str("command_id", id).Msg("The agent has no command record, so a command does not start.")
		wc.rememberRefused(id)
		return false, errNoRecord
	}
	if err != nil {
		log.Error().Err(err).Str("command_id", id).Msg("Could not look up a command, so it does not start and gets no answer.")
		return true, nil
	}
	if !known {
		known, err = wc.recordCommand(grant, id)
	}
	if err != nil && !wc.rememberRefused(id) {
		log.Error().Str("command_id", id).Msg("Too many commands were refused, so this one gets no answer.")
		return true, nil
	}
	if known {
		log.Warn().Str("command_id", id).Msg("Ignored a repeated command.")
	}
	return known, err
}

// knowsCommand reports whether a command was accepted before, or refused by this
// process. While one lookup is slow, others fail at once.
func (wc *WebsocketClient) knowsCommand(id string) (bool, error) {
	wc.unrecordedMu.Lock()
	_, refused := wc.unrecorded[id]
	wc.unrecordedMu.Unlock()
	switch {
	case refused:
		return true, nil
	case wc.journal == nil:
		return false, errNoJournal
	case wc.lookupSlow.Load():
		return false, errSlow
	}
	return waitForJournal(&wc.lookupSlow, func() (bool, error) { return wc.journal.KnowsCommand(id) })
}

// recordCommand writes a command that was not known. While a slow write goes on,
// others fail at once, so that it holds back what is behind them only once.
func (wc *WebsocketClient) recordCommand(grant *agentlease.Grant, id string) (known bool, err error) {
	if !grant.Live() {
		return false, errGrantEnded
	}
	accepted, err := false, errSlow
	if !wc.journalSlow.Load() {
		accepted, err = waitForJournal(&wc.journalSlow, func() (bool, error) {
			return wc.journal.AcceptCommand(id, grant.Connection())
		})
	}
	if err != nil {
		log.Error().Err(err).Str("command_id", id).Msg("Could not record a command, so it does not start.")
		return false, errNotRecorded
	}
	return !accepted, nil
}

// rememberRefused keeps the ID of a command that Alpacon will hear did not start,
// because it must not start later. It reports false when there is no room left.
func (wc *WebsocketClient) rememberRefused(id string) bool {
	wc.unrecordedMu.Lock()
	defer wc.unrecordedMu.Unlock()
	if len(wc.unrecorded) >= cancelledCommandLimit {
		return false
	}
	if wc.unrecorded == nil {
		wc.unrecorded = make(map[string]struct{})
	}
	wc.unrecorded[id] = struct{}{}
	return true
}

// waitForJournal waits at most journalWait for use, which goes on after that. slow
// is set from then until it is done.
func waitForJournal[T any](slow *atomic.Bool, use func() (T, error)) (value T, err error) {
	type outcome struct {
		value T
		err   error
	}
	done := make(chan outcome, 1)
	safego.Go("dispatch journal", func() {
		result := outcome{err: errors.New("the journal failed")}
		defer func() {
			done <- result
			slow.Store(false)
		}()
		result.value, result.err = use()
	}, nil)
	timer := time.NewTimer(journalWait)
	defer timer.Stop()
	select {
	case result := <-done:
		return result.value, result.err
	case <-timer.C:
	}
	slow.Store(true)
	select {
	case result := <-done: // it may have cleared slow before the line above
		slow.Store(false)
		return result.value, result.err
	default:
		return value, errSlow
	}
}

// startWhileLive checks the grant again before a process of a command is prepared
// and right before each attempt to launch it. Once one runs, the command has started
// and runs to its end.
func startWhileLive(ctx context.Context, grant *agentlease.Grant) context.Context {
	if grant == nil {
		return ctx
	}
	ctx = agentlease.WithGrant(ctx, grant)
	guard, check := common.ProcessStartGuardFromContext(ctx), common.ProcessLaunchCheckFromContext(ctx)
	observe := common.ProcessObserverFromContext(ctx)
	work := ctx
	ctx = common.WithProcessObserver(ctx, func(commandID string, pid int) {
		agentlease.Started(work)
		if observe != nil {
			observe(commandID, pid)
		}
	})
	ctx = common.WithProcessLaunchCheck(ctx, func() error {
		if check != nil {
			if err := check(); err != nil {
				return err
			}
		}
		return agentlease.CheckStart(work)
	})
	return common.WithProcessStartGuard(ctx, func() (func(), error) {
		release := func() {}
		if guard != nil {
			var err error
			if release, err = guard(); err != nil {
				return nil, err
			}
		}
		if err := agentlease.CheckStart(work); err != nil {
			release()
			return nil, err
		}
		return release, nil
	})
}

// useJournal loads the results that answer a repeated control. A journal that
// cannot be read or written costs only that memory, never a control. Results that
// arrive after journalWait still count from then on.
func (r *WorkSessionRegistry) useJournal(journal DispatchJournal) {
	r.mu.Lock()
	r.journal, r.receipts = journal, make(map[string]WorkSessionControlResult)
	r.mu.Unlock()
	_, err := waitForJournal(new(atomic.Bool), func() (struct{}, error) {
		saved, err := journal.Receipts()
		r.addSaved(saved)
		return struct{}{}, err
	})
	if err != nil {
		log.Error().Err(err).Msg("Could not read the results of earlier work session controls.")
	}
}

// addSaved adds saved results to those recorded since the start, which stay.
func (r *WorkSessionRegistry) addSaved(saved map[string][]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, raw := range saved {
		if _, newer := r.receipts[id]; newer {
			continue
		}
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

// savedReceipt is a result on its way to the journal.
type savedReceipt struct {
	id     string
	result WorkSessionControlResult
}

// record keeps what a control reached. Memory has it at once, and the journal gets
// it in the background: an effect must not wait for the disk, and one that was not
// saved before the agent ends only happens again.
func (r *WorkSessionRegistry) record(msg workSessionControl, result WorkSessionControlResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.receipts == nil {
		return
	}
	oldest := r.now().Add(-receiptRetention)
	for id, receipt := range r.receipts {
		if observed, err := time.Parse(time.RFC3339Nano, receipt.ObservedAt); err != nil || observed.Before(oldest) {
			delete(r.receipts, id)
		}
	}
	id := r.receiptID(msg)
	r.receipts[id] = result
	r.unsaved = append(r.unsaved, savedReceipt{id, result})
	if len(r.unsaved) == 1 {
		safego.Go("work session receipts", r.saveReceipts, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.unsaved = nil
		})
	}
}

// saveReceipts writes the results one at a time until none is left.
func (r *WorkSessionRegistry) saveReceipts() {
	for left := true; left; {
		r.mu.Lock()
		next, journal := r.unsaved[0], r.journal
		r.mu.Unlock()
		raw, err := json.Marshal(next.result)
		if err == nil {
			err = journal.SaveReceipt(next.id, raw)
		}
		if err != nil {
			log.Error().Err(err).Str("work_session_id", next.result.WorkSessionID).Msg("Could not record the result of a work session control.")
		}
		r.mu.Lock()
		r.unsaved = r.unsaved[1:]
		left = len(r.unsaved) > 0
		r.mu.Unlock()
	}
}
