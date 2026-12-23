package runner

import (
	"container/list"
	"context"
	"sync"
	"time"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/rs/zerolog/log"
)

const (
	cancelledCommandLimit = 10000
	cancelledCommandTTL   = time.Hour
	// maxCommandID is the longest command ID that a cancel can name.
	maxCommandID = 128
)

type recentCommand struct {
	id        string
	cancelled bool
	effective bool
	expires   time.Time
}

type commandCancellations struct {
	mu            sync.Mutex
	active        map[string]map[*commandcancel.State]struct{}
	recent        map[string]*list.Element
	order         list.List
	finished      map[string]*list.Element
	finishedOrder list.List
}

func (c *commandCancellations) prune(now time.Time) {
	for e := c.order.Front(); e != nil; e = c.order.Front() {
		entry := e.Value.(recentCommand)
		if entry.expires.After(now) && c.order.Len() <= cancelledCommandLimit {
			break
		}
		delete(c.recent, entry.id)
		c.order.Remove(e)
	}
}

func (c *commandCancellations) remember(id string, cancelled bool, now time.Time) {
	if c.recent == nil {
		c.recent = make(map[string]*list.Element)
	}
	effective := false
	if e := c.recent[id]; e != nil {
		effective = e.Value.(recentCommand).effective
		c.order.Remove(e)
	}
	c.recent[id] = c.order.PushBack(recentCommand{id: id, cancelled: cancelled, effective: effective, expires: now.Add(cancelledCommandTTL)})
	c.prune(now)
}

func (c *commandCancellations) register(parent context.Context, id string) (context.Context, *commandcancel.State) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.prune(now)
	ctx, state := commandcancel.NewContext(parent)
	if c.active == nil {
		c.active = make(map[string]map[*commandcancel.State]struct{})
	}
	if c.active[id] == nil {
		c.active[id] = make(map[*commandcancel.State]struct{})
	}
	c.active[id][state] = struct{}{}
	if e := c.recent[id]; e != nil && e.Value.(recentCommand).cancelled {
		state.Cancel()
	}
	return ctx, state
}

func (c *commandCancellations) wasCancelled(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(time.Now())
	e := c.recent[id]
	return e != nil && e.Value.(recentCommand).cancelled
}

// known reports whether this process has the command, or has lately finished it or
// ended it on a cancel. A cancel that came before its command does not count.
func (c *commandCancellations) known(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	recent := c.recent[id]
	return len(c.active[id]) > 0 || c.finished[id] != nil || recent != nil && recent.Value.(recentCommand).effective
}

func (c *commandCancellations) cancel(id string) {
	if id == "" || len(id) > maxCommandID {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.prune(now)
	if len(c.active[id]) == 0 {
		log.Debug().Str("command_id", id).Msg("Cancel received for an unknown or finished command")
		if e := c.finished[id]; e != nil && e.Value.(recentCommand).expires.After(now) {
			return
		}
		// No immediate report or process action; retain an out-of-order cancellation.
		c.remember(id, true, now)
		return
	}
	for state := range c.active[id] {
		state.Cancel()
	}
	c.remember(id, true, now)
}

func (c *commandCancellations) finish(id string, state *commandcancel.State) (bool, []int) {
	return c.unregister(id, state, true)
}

func (c *commandCancellations) unregister(id string, state *commandcancel.State, finished bool) (bool, []int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cancelled, survivors := state.Finish()
	if cancelled {
		if e := c.recent[id]; e != nil {
			entry := e.Value.(recentCommand)
			entry.effective = true
			e.Value = entry
		}
	}
	delete(c.active[id], state)
	if len(c.active[id]) == 0 {
		delete(c.active, id)
		if finished && !cancelled {
			if e := c.recent[id]; e != nil && !e.Value.(recentCommand).effective {
				delete(c.recent, id)
				c.order.Remove(e)
			}
		}
	}
	if finished && id != "" && len(id) <= maxCommandID && !cancelled {
		if c.finished == nil {
			c.finished = make(map[string]*list.Element)
		}
		if e := c.finished[id]; e != nil {
			c.finishedOrder.Remove(e)
		}
		c.finished[id] = c.finishedOrder.PushBack(recentCommand{id: id, expires: time.Now().Add(cancelledCommandTTL)})
		for e := c.finishedOrder.Front(); e != nil; e = c.finishedOrder.Front() {
			entry := e.Value.(recentCommand)
			if entry.expires.After(time.Now()) && c.finishedOrder.Len() <= cancelledCommandLimit {
				break
			}
			delete(c.finished, entry.id)
			c.finishedOrder.Remove(e)
		}
	}
	return cancelled, survivors
}

// cancellationRegistryKey lets a long-lived handler keep its own registration.
// Its lifetime is independent of the command runner's context and finish report.
type cancellationRegistryKey struct{}
