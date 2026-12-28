// Package commandcancel carries an explicit server cancellation through command handlers.
package commandcancel

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

const GracePeriod = 5 * time.Second

var ErrCancelled = errors.New("command cancelled by server")

// ErrEndUnconfirmed reports that the processes of a terminated command could not
// be listed, so some may still run.
var ErrEndUnconfirmed = errors.New("command end could not be confirmed")

type contextKey struct{}

type State struct {
	mu          sync.Mutex
	cancel      context.CancelCauseFunc
	requested   bool
	cancelled   bool
	unconfirmed bool
	finished    bool
	survivors   []int
}

func NewContext(parent context.Context) (context.Context, *State) {
	ctx, cancel := context.WithCancelCause(parent)
	state := &State{cancel: cancel}
	return context.WithValue(ctx, contextKey{}, state), state
}

func FromContext(ctx context.Context) *State {
	state, _ := ctx.Value(contextKey{}).(*State)
	return state
}

func (s *State) Cancel() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.finished {
		s.requested = true
		s.cancel(ErrCancelled)
	}
}

// Finish returns what to report: whether the command was cancelled, and the
// processes that may still run. A command whose end is unconfirmed has survivors
// and is not reported as cancelled.
func (s *State) Finish() (bool, []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finished = true
	s.cancel(context.Canceled)
	return s.cancelled && !s.unconfirmed, slices.Clone(s.survivors)
}

// RecordTermination keeps what terminating the command's processes left:
// survivors, and whether err says that their end is unconfirmed.
func (s *State) RecordTermination(survivors []int, err error) {
	s.AddSurvivors(survivors)
	if errors.Is(err, ErrEndUnconfirmed) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.unconfirmed = true
	}
}

// Effective reports whether execution acted on the server's cancellation
// request, also when it left survivors that no signal reached.
func (s *State) Effective() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancelled || len(s.survivors) > 0
}

func (s *State) AddSurvivors(pids []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.survivors = append(s.survivors, pids...)
	slices.Sort(s.survivors)
	s.survivors = slices.Compact(s.survivors)
}

// Observe records that execution acted on the server's cancellation request.
func (s *State) Observe() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.requested {
		s.cancelled = true
	}
}

// StopRequests fixes the close decision before the process can be reaped.
func (s *State) StopRequests() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finished = true
	return s.requested
}
