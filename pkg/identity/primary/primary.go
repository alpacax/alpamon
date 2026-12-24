// Package primary connects a protected installation to Alpacon. It proves the
// installation key for each connection, keeps the grant of the admitted one,
// answers probes on the exact socket that received them, and waits on a claim
// when another installation holds the server.
package primary

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog/log"
)

const (
	connectPath = "/ws/servers/backhaul/"

	requestTimeout = 10 * time.Second
	// admissionLimit bounds the first grant and each renewal.
	admissionLimit = 10 * time.Second
	renewInterval  = 15 * time.Second
	probeWindow    = 20 * time.Second
	// restrictedLimit leaves a probe time to end after the connection opened.
	restrictedLimit = probeWindow + 5*time.Second
	writeLimit      = 10 * time.Second

	minWait     = 5 * time.Second
	maxWait     = 120 * time.Second
	defaultWait = 120 * time.Second
)

const (
	closeClonePending    = 4409
	closeIdentityWait    = 4410
	closeCloneBlocked    = 4413
	closeIdentityRetired = 4414
	closeIdentityUnbound = 4415
)

// Config holds what a Runtime needs from the agent.
type Config struct {
	Store         *identity.Store
	Lease         *agentlease.Lease
	Client        *http.Client
	ServerURL     string
	ServerID      string
	Authorization string
	CaCert        string // the configured CA file, for the commands in messages
	// Adopt puts a handed-off server into the configuration and restarts the
	// agent. Until the configuration is saved for good, the store keeps the
	// credential, and the next start saves it.
	Adopt func(identity.Handoff) error
	// Fingerprint replaces identity.CollectFingerprint in tests.
	Fingerprint func(ctx context.Context, salt []byte, skipCloud bool) (identity.Fingerprint, error)
}

// Runtime implements runner.PrimaryLink.
type Runtime struct {
	config Config
	sleep  func(context.Context, time.Duration) error
	random func() float64
	// probeWindow is the lifetime of a probe. Probes closer than this can overlap.
	probeWindow time.Duration

	mu      sync.Mutex
	link    *link
	stopped bool

	// The rest is owned by the goroutine that dials.

	// discover asks for the state of a claim before the next connection. It is
	// set when a candidate key exists whose last probe may have opened one.
	discover bool
	// closed is the close code of the last admitted connection, if it says how
	// to go on.
	closed error
	// host is the last fingerprint that the current Dial took.
	host *identity.Fingerprint
}

var _ runner.PrimaryLink = (*Runtime)(nil)

// New returns the runtime for a server that Store has a binding for.
func New(config Config) *Runtime {
	if config.Fingerprint == nil {
		config.Fingerprint = identity.CollectFingerprint
	}
	return &Runtime{config: config, sleep: sleep, random: rand.Float64, probeWindow: probeWindow, discover: true}
}

// Dial implements runner.PrimaryLink. It returns an error only when an ordinary
// backoff should come before the next attempt. The caller slows down for as long as
// the error is a *runner.HandshakeError that refuses the credential, so nothing
// else leaves here as one.
func (r *Runtime) Dial(ctx context.Context, url string, header http.Header, dial runner.DialFunc) (*websocket.Conn, error) {
	conn, err := r.dial(ctx, url, header, dial)
	if err != nil && !errors.Is(err, errCredentialRefused) {
		if refusal, ok := errors.AsType[*runner.HandshakeError](err); ok {
			err = fmt.Errorf("%w (HTTP %d)", refusal.Err, refusal.StatusCode)
		}
	}
	return conn, err
}

func (r *Runtime) dial(ctx context.Context, url string, header http.Header, dial runner.DialFunc) (*websocket.Conn, error) {
	r.retireCurrent(false)
	r.host = nil
	refused := 0 // how many keys the server does not accept
	closed := r.closed
	r.closed = nil
	renewed := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if r.isStopped() {
			return nil, halt(ctx)
		}
		binding, err := r.config.Store.Binding(ctx, r.config.ServerID)
		if err != nil {
			return nil, err
		}
		if binding.CaseID != "" || (binding.Candidate != nil && r.discover) {
			r.discover = false
			if err := r.waitForClaim(ctx, false); err != nil {
				return nil, err
			}
			continue
		}
		keys := binding.Keys
		if binding.Recovery != nil {
			keys = append(slices.Clip(keys), binding.Recovery.Key)
		}
		refused = min(refused, len(keys)-1)
		err, closed = closed, nil
		if err == nil {
			var conn *websocket.Conn
			if conn, err = r.connect(ctx, binding, keys[refused], url, header, dial); err == nil {
				return conn, nil
			}
		}
		if errors.Is(err, errCopiedRegistration) {
			log.Error().Msgf("This server was registered on another host, and this disk is a copy of that one. The agent does not connect. "+
				"To register this host as a new server, run: %s", config.RegisterCommand(r.config.ServerURL, r.config.CaCert))
			return nil, halt(ctx)
		}
		if errors.Is(err, errCopiedKey) {
			if renewed {
				return nil, err
			}
			renewed = true
			if err := r.newRecoveryKey(ctx); err != nil {
				return nil, err
			}
			continue
		}
		if errors.Is(err, errUnclearHost) {
			log.Error().Msgf("It is not clear that this host is the one that was registered, so the agent does not connect. It checks again later. "+
				"To register this host as a new server, run: %s", config.RegisterCommand(r.config.ServerURL, r.config.CaCert))
			return nil, err
		}
		action, wait := classify(err)
		log.Debug().Err(err).Msg("The protected connection was not admitted.")
		switch action {
		case actionWait:
			err = r.sleep(ctx, r.later(wait))
		case actionClaim:
			err = r.claimAfter(ctx, err)
		case actionNextKey:
			refused++
			if refused < len(keys) {
				continue
			}
			// The claim may have ended with another server for this installation.
			r.discover = binding.Candidate != nil
			if binding.Recovery != nil || renewed || r.host == nil {
				return nil, err
			}
			if !r.host.Recognizable() {
				log.Warn().Msg("Alpacon accepts no key of this host. The agent makes no new key yet, because it could not recognize this host later. It checks again later.")
				return nil, err
			}
			renewed = true
			if err := r.newRecoveryKey(ctx); err != nil {
				return nil, err
			}
			log.Warn().Msg("Alpacon accepts no key of this host. If this host is the original server, an administrator has to say so in Alpacon. " +
				"Run 'alpamon identity show-code' on this host for the next step.")
			continue
		case actionStop:
			if binding.Candidate != nil {
				claimed := r.claimAfter(ctx, err)
				if !isNoClaim(claimed) {
					err = claimed
					break
				}
			}
			if err := r.config.Store.DropRecoveryKey(ctx, r.config.ServerID); err != nil {
				log.Warn().Err(err).Msg("Failed to drop the recovery key.")
			}
			log.Error().Err(err).Msg("Alpacon ended the use of this server identity. The agent stops reconnecting.")
			return nil, halt(ctx)
		default:
			r.discover = r.discover || (binding.Candidate != nil && isUnauthorized(err))
			return nil, err
		}
		if err != nil {
			return nil, err
		}
	}
}

// checkHost refuses to connect with a registration or a recovery key that came to
// this host on a copied disk.
func checkHost(binding identity.Binding, key identity.Key, host identity.Fingerprint) error {
	if binding.RegisteredOn != nil {
		if same, known := identity.SameInstallation(*binding.RegisteredOn, host); !known {
			return errUnclearHost
		} else if !same {
			return errCopiedRegistration
		}
	}
	if binding.Recovery != nil && key.PublicKey == binding.Recovery.PublicKey {
		if same, known := identity.SameInstallation(binding.Recovery.Host, host); !known {
			return errUnclearHost
		} else if !same {
			return errCopiedKey
		}
	}
	return nil
}

// newRecoveryKey saves a key that only this host uses. The server accepts it once
// an administrator entered it for the original server.
func (r *Runtime) newRecoveryKey(ctx context.Context) error {
	if err := r.config.Store.NewRecoveryKey(ctx, r.config.ServerID, *r.host); err != nil {
		return fmt.Errorf("save the recovery key: %w", err)
	}
	return nil
}

// connect opens one connection with key. It returns only an admitted one.
func (r *Runtime) connect(ctx context.Context, binding identity.Binding, key identity.Key, url string, header http.Header, dial runner.DialFunc) (*websocket.Conn, error) {
	nonce, err := randomNonce()
	if err != nil {
		return nil, err
	}
	issued, err := r.requestChallenge(ctx, binding.WorkspaceID, "connect", nonce, map[string]string{"Authorization": r.config.Authorization})
	if refusal, ok := errors.AsType[*runner.HandshakeError](err); ok && refusal.Code != "agent_lease_required" &&
		(refusal.StatusCode == http.StatusUnauthorized || refusal.StatusCode == http.StatusForbidden) {
		return nil, fmt.Errorf("%w: %w", errCredentialRefused, err)
	}
	if err != nil {
		return nil, err
	}
	host, err := r.config.Fingerprint(ctx, issued.salt, binding.SkipCloud)
	if err != nil {
		return nil, err
	}
	r.host = &host
	if err := checkHost(binding, key, host); err != nil {
		return nil, err
	}
	proof, err := prove(ctx, binding, key, host, issued, "connect", http.MethodGet, connectPath)
	if err != nil {
		return nil, err
	}
	header = header.Clone()
	for name, value := range proof {
		header.Set(name, value)
	}
	sent := agentlease.Now()
	dialCtx, cancel := context.WithTimeout(ctx, admissionLimit)
	conn, err := dial(dialCtx, url, header)
	cancel()
	if err != nil {
		return nil, err
	}
	current := newLink(conn)
	if !r.setCurrent(current) {
		current.retire(true)
		return nil, errRetired
	}
	defer context.AfterFunc(ctx, func() { current.retire(true) })()
	if err := r.awaitAdmission(ctx, current, key, proof[agentlease.FingerprintHeader], sent); err != nil {
		current.retire(false)
		return nil, err
	}
	return conn, nil
}

// awaitAdmission reads the first identity messages of a new connection. Until
// the admission it may only answer a probe.
func (r *Runtime) awaitAdmission(ctx context.Context, current *link, key identity.Key, fingerprint string, sent agentlease.Instant) error {
	current.conn.SetReadLimit(maxFrameSize)
	if err := current.conn.SetReadDeadline(time.Now().Add(sent.Add(restrictedLimit).Until())); err != nil {
		return err
	}
	answered := false
	for {
		_, message, err := current.conn.ReadMessage()
		if err != nil {
			return err
		}
		query, data, err := parseFrame(message)
		if err != nil {
			return err
		}
		switch query {
		case "overlap_challenge":
			if answered {
				continue
			}
			answered = true
			if err := r.answerOverlap(ctx, current, data, sent.Add(restrictedLimit)); err != nil {
				return err
			}
		case "admitted":
			return r.admit(ctx, current, key, fingerprint, data, sent)
		case "":
			return errors.New("the connection carried work before it was admitted")
		}
	}
}

func (r *Runtime) admit(ctx context.Context, current *link, key identity.Key, fingerprint string, data members, sent agentlease.Instant) error {
	message, err := parseAdmitted(data)
	if err != nil {
		return err
	}
	if message.server != r.config.ServerID {
		return errors.New("the grant is for another server")
	}
	deadline := sent.Add(message.grant)
	if sent.Add(admissionLimit).Passed() || deadline.Passed() {
		return errors.New("the grant arrived too late")
	}
	// A failure keeps every key, and the next connection tries them all again.
	if err := r.config.Store.AcceptKey(ctx, r.config.ServerID, key); err != nil {
		if errors.Is(err, identity.ErrStoreClosed) {
			return err
		}
		log.Error().Err(err).Msg("Failed to save the admitted installation key.")
	}
	secret, err := recode(message.secret, base64.StdEncoding, base64.RawURLEncoding)
	if err != nil {
		return err
	}
	if !current.admit(message, deadline, func() *agentlease.Grant {
		return r.config.Lease.Install(fingerprint, message.connection+"."+secret, message.generation, deadline)
	}) {
		return errRetired
	}
	r.discover = false
	reply := current.conn.CloseHandler()
	current.conn.SetCloseHandler(func(code int, text string) error {
		closed := &websocket.CloseError{Code: code, Text: text}
		if next, _ := classify(closed); next != actionBackoff {
			r.closed = closed
		}
		return reply(code, text)
	})
	safego.Go("identity grant renewal", func() {
		if err := current.renew(message.grant, sent, admissionLimit); err != nil {
			log.Warn().Err(err).Msg("Lost the grant of the backhaul connection; reconnecting.")
			current.retire(false)
		}
	}, func() { current.retire(false) })
	return nil
}

func (r *Runtime) answerOverlap(ctx context.Context, current *link, data members, deadline agentlease.Instant) error {
	probe, err := parseOverlap(data)
	if err != nil {
		return err
	}
	// The key is saved before it is sent. Without it no answer goes out.
	key, err := r.config.Store.ProposeCandidate(ctx, r.config.ServerID, probe.Probe)
	if err != nil {
		return fmt.Errorf("save the proposed key: %w", err)
	}
	if probe.Key, err = wireKey(key); err != nil {
		return err
	}
	// Another host is connected, so Alpacon takes a key that connects now for a copy's.
	if err := r.config.Store.DropRecoveryKey(ctx, r.config.ServerID); err != nil {
		return fmt.Errorf("drop the recovery key: %w", err)
	}
	r.discover = true
	return current.write(frame("overlap_ack", probe), agentlease.Earlier(deadline, agentlease.Now().Add(writeLimit)), nil)
}

// Receive implements runner.PrimaryLink.
func (r *Runtime) Receive(ctx context.Context, conn *websocket.Conn, message []byte) (*agentlease.Grant, error) {
	current := r.current(conn)
	if current == nil {
		return nil, errRetired
	}
	query, data, err := parseFrame(message)
	switch query {
	case "":
		if !current.grant.Live() {
			current.retire(false)
			return nil, agentlease.ErrNoGrant
		}
		return current.grant, nil
	case "grant_renewed":
		if err == nil {
			err = current.renewed(data)
		}
		if err != nil {
			current.retire(false)
			return nil, err
		}
	case "liveness_challenge":
		if err == nil {
			err = r.answerLiveness(ctx, current, data)
		}
		if err != nil {
			// Silence is always safe here: only an answer can be wrong.
			log.Warn().Err(err).Msg("Did not answer a probe of the backhaul connection.")
		}
	default:
		log.Debug().Msg("Ignored an identity message that this connection does not expect.")
	}
	return nil, nil
}

func (r *Runtime) answerLiveness(ctx context.Context, current *link, data members) error {
	probe, err := parseLiveness(data)
	if err != nil {
		return err
	}
	if probe.Connection != current.connection || probe.Generation != current.generation {
		return errors.New("the probe is for another connection")
	}
	now := time.Now()
	fresh := current.lastProbe.IsZero() || now.Sub(current.lastProbe) >= r.probeWindow
	current.lastProbe = now
	key, last, err := r.config.Store.ProposeIncumbent(ctx, r.config.ServerID, probe.Probe, fresh)
	if errors.Is(err, identity.ErrTooManyProposals) {
		current.retire(true)
	}
	if err != nil {
		return fmt.Errorf("save the proposed key: %w", err)
	}
	if probe.Key, err = wireKey(key); err != nil {
		return err
	}
	err = current.write(frame("liveness_response", probe), agentlease.Now().Add(writeLimit), nil)
	if last && current.expiry == nil {
		// The next probe would need a key that the list has no room for, and the
		// admission of a new connection ends the list. Overlapping probes get this key.
		current.expiry = time.AfterFunc(r.probeWindow, func() { current.retire(true) })
	}
	return err
}

// Send implements runner.PrimaryLink.
func (r *Runtime) Send(conn *websocket.Conn, data any) error {
	current := r.current(conn)
	if current == nil {
		return errRetired
	}
	return current.write(data, agentlease.Now().Add(writeLimit), nil)
}

// Retire implements runner.PrimaryLink.
func (r *Runtime) Retire(conn *websocket.Conn, clean bool) {
	r.mu.Lock()
	current := r.link
	r.mu.Unlock()
	if current != nil && current.conn == conn {
		current.retire(clean)
	}
}

// Stop implements runner.PrimaryLink. It must return before the store closes,
// so that the next process never shares a server with this one.
func (r *Runtime) Stop() {
	r.mu.Lock()
	r.stopped = true
	r.mu.Unlock()
	r.retireCurrent(true)
}

func (r *Runtime) retireCurrent(clean bool) {
	r.mu.Lock()
	current := r.link
	r.mu.Unlock()
	if current != nil {
		current.retire(clean)
	}
}

func (r *Runtime) setCurrent(next *link) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return false
	}
	r.link = next
	return true
}

func (r *Runtime) current(conn *websocket.Conn) *link {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.link == nil || r.link.conn != conn || r.link.retired() {
		return nil
	}
	return r.link
}

func (r *Runtime) isStopped() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopped
}

// later adds up to a fifth to a wait that Alpacon asked for, never less.
func (r *Runtime) later(wait time.Duration) time.Duration {
	return wait + time.Duration(r.random()*0.2*float64(wait))
}

type action int

const (
	actionBackoff action = iota
	actionWait
	actionNextKey
	actionClaim
	actionStop
)

// classify maps a refusal, before or after the upgrade, to what to do next. What
// it does not know gets the ordinary backoff. Nothing leads to an unprotected
// connection.
func classify(err error) (action, time.Duration) {
	if closed, ok := errors.AsType[*websocket.CloseError](err); ok {
		switch closed.Code {
		case closeClonePending, closeIdentityUnbound:
			return actionClaim, 0
		case closeIdentityWait:
			text, found := strings.CutPrefix(closed.Text, "identity_wait ")
			if !found {
				text = ""
			}
			return actionWait, parseWait(text)
		case closeCloneBlocked, closeIdentityRetired:
			return actionStop, 0
		}
		return actionBackoff, 0
	}
	refusal, ok := errors.AsType[*runner.HandshakeError](err)
	if !ok {
		return actionBackoff, 0
	}
	switch refusal.StatusCode {
	case http.StatusConflict:
		if refusal.Code == "identity_wait" {
			return actionWait, parseWait(refusal.RetryAfter)
		}
		if refusal.Code == "agent_clone_pending" || refusal.Code == "agent_identity_unbound" {
			return actionClaim, 0
		}
	case http.StatusForbidden:
		switch refusal.Code {
		case "agent_lease_required":
			return actionNextKey, 0
		case "agent_clone_blocked", "agent_identity_retired":
			return actionStop, 0
		}
	case http.StatusServiceUnavailable, http.StatusTooManyRequests:
		if refusal.RetryAfter != "" {
			return actionWait, parseWait(refusal.RetryAfter)
		}
	}
	return actionBackoff, 0
}

func parseWait(text string) time.Duration {
	seconds, err := strconv.Atoi(text)
	wait := time.Duration(seconds) * time.Second
	if err != nil || strconv.Itoa(seconds) != text || wait < minWait || wait > maxWait {
		return defaultWait
	}
	return wait
}

// RefusesServer reports whether err is an answer of Alpacon that it does not accept
// this server any more, whatever key the host has. Any other refusal can pass.
func RefusesServer(err error) bool {
	refusal, ok := errors.AsType[*runner.HandshakeError](err)
	if !ok {
		return false
	}
	if refusal.StatusCode == http.StatusUnauthorized {
		return refusal.Code == "auth_authentication_failed"
	}
	next, _ := classify(refusal)
	return next == actionStop
}

func isUnauthorized(err error) bool {
	refusal, ok := errors.AsType[*runner.HandshakeError](err)
	return ok && slices.Contains([]int{http.StatusUnauthorized, http.StatusForbidden}, refusal.StatusCode)
}

// halt blocks until ctx ends.
func halt(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
