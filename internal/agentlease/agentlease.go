// Package agentlease holds the authority that the primary connection of a
// protected installation gives to every other request the agent makes. An
// installation that never calls Protect sends no lease and never waits for one.
package agentlease

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
)

const (
	FingerprintHeader = "Alpacon-Host-Fingerprint"
	LeaseHeader       = "Alpacon-Agent-Lease"
	ChallengeHeader   = "Alpacon-Identity-Challenge"
	KeyHeader         = "Alpacon-Identity-Key"
	ProofHeader       = "Alpacon-Identity-Proof"
	SourceHeader      = "Alpacon-Identity-Source"
)

// ErrNoGrant means a protected installation has no live primary connection.
var ErrNoGrant = errors.New("the primary connection to Alpacon has no live grant")

var (
	// ErrEnded refuses a command that has not started.
	ErrEnded = errors.New("the connection that delivered the command ended before it started")
	// errEndedSince refuses a request of a command that has started.
	errEndedSince = errors.New("the connection that delivered the command has ended; try again")
)

// Agent is the lease of this process.
var Agent = &Lease{}

// Strip removes everything that proves this installation from header.
func Strip(header http.Header) {
	for _, name := range []string{FingerprintHeader, LeaseHeader, ChallengeHeader, KeyHeader, ProofHeader, SourceHeader} {
		header.Del(name)
	}
}

// Lease tracks the current grant.
type Lease struct {
	mu        sync.Mutex
	protected bool
	grant     *Grant
	// installed is closed and replaced when a grant is installed.
	installed chan struct{}
}

// Grant is the authority of one primary connection. The nil Grant belongs to an
// unprotected installation and never ends.
type Grant struct {
	mu          sync.Mutex
	fingerprint string
	lease       string
	generation  string
	deadline    Instant
	done        chan struct{}
	ended       bool
	next        int
	onEnd       map[int]func()
}

// Protect makes every request need a grant. It cannot be undone.
func (l *Lease) Protect() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.protected = true
	if l.installed == nil {
		l.installed = make(chan struct{})
	}
}

// Protected reports whether requests need a grant.
func (l *Lease) Protected() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.protected
}

// Install makes a new grant current and ends the previous one. lease is the value
// of LeaseHeader, which starts with the connection ID, and generation the host
// generation that the connection was admitted for.
func (l *Lease) Install(fingerprint, lease, generation string, deadline Instant) *Grant {
	grant := &Grant{
		fingerprint: fingerprint, lease: lease, generation: generation, deadline: deadline,
		done: make(chan struct{}), onEnd: make(map[int]func()),
	}
	l.mu.Lock()
	previous := l.grant
	l.grant = grant
	installed := l.installed
	l.installed = make(chan struct{})
	l.mu.Unlock()
	previous.End()
	if installed != nil {
		close(installed)
	}
	return grant
}

// Current returns the live grant. It is nil without an error when the
// installation is not protected.
func (l *Lease) Current() (*Grant, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.protected {
		return nil, nil
	}
	if l.grant == nil || !l.grant.Live() {
		return nil, ErrNoGrant
	}
	return l.grant, nil
}

// Wait returns the live grant, waiting for one until ctx ends.
func (l *Lease) Wait(ctx context.Context) (*Grant, error) {
	for {
		l.mu.Lock()
		installed := l.installed
		l.mu.Unlock()
		grant, err := l.Current()
		if err == nil {
			return grant, nil
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(ErrNoGrant, ctx.Err())
		case <-installed:
		}
	}
}

// Live reports whether the grant still gives authority.
func (g *Grant) Live() bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.ended && !g.deadline.Passed()
}

// Extend moves the deadline of a grant that is still live.
func (g *Grant) Extend(deadline Instant) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended || g.deadline.Passed() {
		return false
	}
	g.deadline = deadline
	return true
}

// End retires the grant for good and runs its OnEnd functions.
func (g *Grant) End() {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.ended {
		g.mu.Unlock()
		return
	}
	g.ended = true
	close(g.done)
	callbacks := g.onEnd
	g.onEnd = nil
	g.mu.Unlock()
	for _, callback := range callbacks {
		callback()
	}
}

// Done is closed when the grant ends. It is nil for the nil Grant.
func (g *Grant) Done() <-chan struct{} {
	if g == nil {
		return nil
	}
	return g.done
}

// OnEnd runs end once when the grant ends, or now if it already has. The
// returned function forgets it. end must not block.
func (g *Grant) OnEnd(end func()) (forget func()) {
	if g == nil {
		return func() {}
	}
	g.mu.Lock()
	if g.ended {
		g.mu.Unlock()
		end()
		return func() {}
	}
	defer g.mu.Unlock()
	id := g.next
	g.next++
	g.onEnd[id] = end
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		delete(g.onEnd, id)
	}
}

// Apply returns header with the lease added. The argument is not changed.
func (g *Grant) Apply(header http.Header) http.Header {
	if g == nil {
		return header
	}
	header = header.Clone()
	if header == nil {
		header = make(http.Header)
	}
	header.Set(FingerprintHeader, g.fingerprint)
	header.Set(LeaseHeader, g.lease)
	return header
}

type (
	workKey  struct{}
	probeKey struct{}
)

// work is what one command does under its grant.
type work struct {
	grant   *Grant
	started atomic.Bool

	mu      sync.Mutex
	onStart []func()
}

// WithGrant returns ctx for work that belongs to the connection of grant.
func WithGrant(ctx context.Context, grant *Grant) context.Context {
	return context.WithValue(ctx, workKey{}, &work{grant: grant})
}

// FromContext returns the grant that the work of ctx belongs to, nil without one.
func FromContext(ctx context.Context) *Grant {
	if w, _ := ctx.Value(workKey{}).(*work); w != nil {
		return w.grant
	}
	return nil
}

// CheckStart returns ErrEnded if the work of ctx has not started and its grant has
// ended. Work that has started runs to its end.
func CheckStart(ctx context.Context) error {
	if w, _ := ctx.Value(workKey{}).(*work); w != nil && !w.started.Load() && !w.grant.Live() {
		return ErrEnded
	}
	return nil
}

// Probe returns ctx for a process that only reads. Like any other it needs a live
// connection to start, but the work has not started because of it.
func Probe(ctx context.Context) context.Context {
	if FromContext(ctx) == nil {
		return ctx
	}
	return context.WithValue(ctx, probeKey{}, true)
}

// IsProbe reports whether a process of ctx only reads.
func IsProbe(ctx context.Context) bool {
	return ctx.Value(probeKey{}) != nil
}

// Started records that the work of ctx has started, unless ctx is a probe.
func Started(ctx context.Context) {
	w, _ := ctx.Value(workKey{}).(*work)
	if w == nil || IsProbe(ctx) {
		return
	}
	w.mu.Lock()
	w.started.Store(true)
	onStart := w.onStart
	w.onStart = nil
	w.mu.Unlock()
	for _, start := range onStart {
		start()
	}
}

// HasStarted reports whether the work of ctx has started. Without a grant nothing can
// keep it from its start, so it counts as started.
func HasStarted(ctx context.Context) bool {
	w, _ := ctx.Value(workKey{}).(*work)
	return w == nil || w.grant == nil || w.started.Load()
}

// OnStart runs start once the work of ctx starts, or now if HasStarted. start must not
// block.
func OnStart(ctx context.Context, start func()) {
	if !HasStarted(ctx) {
		w := ctx.Value(workKey{}).(*work)
		w.mu.Lock()
		if !w.started.Load() {
			w.onStart = append(w.onStart, start)
			w.mu.Unlock()
			return
		}
		w.mu.Unlock()
	}
	start()
}

// Begin starts the work of ctx. Call it right before the first change that the agent
// makes itself, and only on a path that makes one: after it, a process of the command
// starts even if the connection has ended. A path that only starts processes leaves
// the check to their start, which begins the work unless the process is a Probe.
func Begin(ctx context.Context) error {
	if err := CheckStart(ctx); err != nil {
		return err
	}
	Started(ctx)
	return nil
}

// ForRequest returns the grant for a request to Alpacon. A command keeps the grant it
// came under, even after it has started. Anything else waits for the current one.
func ForRequest(ctx context.Context) (*Grant, error) {
	grant := FromContext(ctx)
	if grant == nil {
		return Agent.Wait(ctx)
	}
	if grant.Live() {
		return grant, nil
	}
	if err := CheckStart(ctx); err != nil {
		return nil, err
	}
	return nil, errEndedSince
}
