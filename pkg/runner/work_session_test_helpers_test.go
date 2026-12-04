package runner

import (
	"context"
	"github.com/alpacax/alpamon/v2/internal/protocol"
)

func (r *WorkSessionRegistry) owned(id string) (commands, terminals []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.sessions[id]
	if s == nil {
		return nil, nil
	}
	work := s.owned()
	return work.Commands, work.Terminals
}

func TrackWorkSessionProcess(ctx context.Context, commandID string, pid int) {
	if b := workSessionFromContext(ctx); b != nil {
		b.registry.trackProcessAt(b.attribution, ownedKindCommand, commandID, pid)
	}
}

func (r *WorkSessionRegistry) trackProcess(id, kind, commandID string, pid int) {
	r.trackProcessAt(protocol.WorkSession{ID: id}, kind, commandID, pid)
}

func (r *WorkSessionRegistry) registerTerminal(id, terminalID, commandID string) func() {
	return r.registerTerminalAt(protocol.WorkSession{ID: id}, terminalID, commandID)
}
