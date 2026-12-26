package runner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/pool"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/signing"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog/log"
)

// handlerOutcome carries what a message handler wants done with the connection.
// Only the read loop acts on it; the handler never closes or replaces the connection.
type handlerOutcome int

const (
	outcomeContinue handlerOutcome = iota
	outcomeReconnect
)

type commandSubmitter interface {
	Submit(context.Context, func() error) error
}

// PrimaryLink owns the backhaul connection of a protected installation. It
// decides which connection may speak, and nothing writes to one that it retired.
type PrimaryLink interface {
	// Dial returns a connection that Alpacon admitted. It retires the previous
	// one first and waits as long as Alpacon asks it to.
	Dial(ctx context.Context, url string, header http.Header, dial DialFunc) (*websocket.Conn, error)
	// Receive takes every message read from conn. It returns the grant that a
	// message belongs to when that is work for the caller, and otherwise nil. After
	// an error conn is of no more use.
	Receive(ctx context.Context, conn *websocket.Conn, message []byte) (work *agentlease.Grant, err error)
	Send(conn *websocket.Conn, data any) error
	// Retire ends conn for good. With clean it says goodbye first.
	Retire(conn *websocket.Conn, clean bool)
	// Stop retires the current connection and refuses any later one.
	Stop()
}

// DialFunc opens one connection.
type DialFunc func(ctx context.Context, url string, header http.Header) (*websocket.Conn, error)

type WebsocketClient struct {
	// mu guards Conn, keepalive and readLimit: Connect writes Conn from the
	// read loop; Close reads it on shutdown.
	mu sync.Mutex
	// Conn stays exported for outside readers; inside this package use the accessors.
	//
	// Deprecated: use Serve for the read loop and WriteJSON to write.
	Conn *websocket.Conn
	// keepalive belongs to Conn and is replaced with it. Nil for a Conn that Connect did not install.
	keepalive *connKeepalive

	// dial opens a connection; nil means dialWebsocket. Tests swap in a dialer that wraps the socket.
	dial DialFunc

	// link is nil unless this installation is protected.
	link PrimaryLink
	// deliveredUnder is the grant of the message being handled, nil without a link.
	// Only the goroutine that handles messages uses it.
	deliveredUnder *agentlease.Grant
	// journal records commands before they start, nil when not protected.
	journal                 DispatchJournal
	journalSlow, lookupSlow atomic.Bool
	// unrecorded are the commands that were reported as not started without a record.
	unrecordedMu sync.Mutex
	unrecorded   map[string]struct{}
	// reconnectAsked is the connection that a handled message asked to replace.
	reconnectAsked atomic.Pointer[websocket.Conn]

	// keepaliveEnabled makes Connect ping each connection; only Serve sets it,
	// as only its loop acts on a timeout. Owned by the read loop goroutine.
	keepaliveEnabled bool

	// readLimit caps one inbound message on every connection; zero means no cap.
	readLimit int64

	// lastPeerReconnect is owned by the read loop goroutine alone: one read
	// loop per client, so it needs no lock.
	lastPeerReconnect time.Time

	requestHeader        http.Header
	apiSession           *scheduler.Session
	RestartChan          chan struct{}
	ShutDownChan         chan struct{}
	CollectorRestartChan chan struct{}
	pool                 commandSubmitter
	ctxManager           *agent.ContextManager
	dispatcher           CommandDispatcher
	keyManager           *signing.KeyManager
	signingMode          string
	serverID             string

	// connectBackoff outlives a single Connect call: the escalation after
	// repeated rejections is only visible across reconnects.
	connectBackoff *authBackoff

	// workSessions admits governed commands and fences paused sessions.
	workSessions      *WorkSessionRegistry
	planStepIdentity  planStepIdentityResolver
	planStepRefusalMu sync.Mutex
	planStepRefusals  chan func()

	// onAuthenticated holds a callback invoked from Serve after the
	// first successful ReadMessage on each new connection. Used by the
	// workspace-migration watchdog to detect that the new workspace's
	// WebSocket is not merely dial-able but actually streaming traffic
	// (i.e. auth and any in-front-of proxies accepted the agent). The
	// hook must be idempotent because it fires on every reconnect.
	//
	// Stored as an atomic.Pointer so concurrent SetOnAuthenticated calls
	// from outside the Serve goroutine race-safely with Connect.
	onAuthenticated atomic.Pointer[func()]

	// terminalOnce lets only the first of ShutDown and Restart through: root.go
	// waits on both channels in one select, so closing both picks at random.
	terminalOnce  sync.Once
	cancellations commandCancellations
}

const (
	minConnectInterval    = 5 * time.Second
	maxConnectInterval    = 60 * time.Second
	ConnectionReadTimeout = 35 * time.Minute

	eventCommandAckURL    = "/api/events/commands/%s/ack/"
	eventCommandFinURL    = "/api/events/commands/%s/fin/"
	eventCommandRejectURL = "/api/events/commands/%s/reject/"
	eventCommandChunkURL  = "/api/events/commands/%s/chunk/"
)

// MaxMessageSize caps one inbound backhaul message. Console messages are command envelopes
// (file bodies go by URL); 10 MiB matches what the backhaul server takes from the agent.
const MaxMessageSize = 10 << 20

// Keepalive timings. keepaliveInterval is how often the agent pings the
// current connection; keepaliveTimeout is how long it waits for any frame,
// pongs included, once the peer has answered a ping. Vars, not consts, so
// tests can shrink them instead of waiting out real minutes.
var (
	keepaliveInterval = 15 * time.Second
	keepaliveTimeout  = 45 * time.Second
)

// keepaliveWriteWait bounds one ping write, including the wait for a
// WriteJSON that holds the writer.
const keepaliveWriteWait = 10 * time.Second

// connKeepalive is the keepalive state of one connection. Each connection
// gets its own, so a pong on a replaced connection can never shorten the
// deadline of the one that replaced it.
type connKeepalive struct {
	// pongSeen flips once the peer answers a ping. Until then the read loop keeps the caller's
	// long fallback timeout, so a peer that never answers pings is treated as before keepalive.
	pongSeen atomic.Bool

	// closed ends the connection's ping goroutine once the connection is closed.
	closed    chan struct{}
	closeOnce sync.Once
}

func newConnKeepalive() *connKeepalive {
	return &connKeepalive{closed: make(chan struct{})}
}

// stop ends the ping goroutine. Safe to call more than once, and on nil.
func (k *connKeepalive) stop() {
	if k == nil {
		return
	}
	k.closeOnce.Do(func() { close(k.closed) })
}

// readTimeout is the deadline the read loop arms before each read.
func (k *connKeepalive) readTimeout() time.Duration {
	return k.readTimeoutOr(ConnectionReadTimeout)
}

// readTimeoutOr is readTimeout with the caller's own fallback for a peer that has not answered a ping.
func (k *connKeepalive) readTimeoutOr(fallback time.Duration) time.Duration {
	if k != nil && k.pongSeen.Load() {
		return keepaliveTimeout
	}
	return fallback
}

// expired reports whether a read failed because a peer that has answered
// pings went quiet for keepaliveTimeout. Once a pong has arrived the pong
// handler keeps the deadline at keepaliveTimeout, so any read timeout from
// then on is this one.
func (k *connKeepalive) expired(err error) bool {
	if k == nil || !k.pongSeen.Load() {
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// peerReconnectMinInterval paces peer-requested reconnects: the console can
// ask for one in a loop, and connectForever only paces failed dials. A var,
// not a const, so tests can shrink it instead of running at real pacing.
var peerReconnectMinInterval = 5 * time.Second

func NewWebsocketClient(session *scheduler.Session, ctxManager *agent.ContextManager, workerPool *pool.Pool) *WebsocketClient {
	headers := http.Header{
		"Authorization": {fmt.Sprintf(`id="%s", key="%s"`, config.GlobalSettings.ID, config.GlobalSettings.Key)},
		"Origin":        {config.GlobalSettings.ServerURL},
		"User-Agent":    {utils.GetUserAgent("alpamon")},
	}

	wc := &WebsocketClient{
		requestHeader:        headers,
		apiSession:           session,
		RestartChan:          make(chan struct{}),
		ShutDownChan:         make(chan struct{}),
		CollectorRestartChan: make(chan struct{}, 1),
		pool:                 workerPool,
		ctxManager:           ctxManager,
		signingMode:          config.GlobalSettings.SigningMode,
		serverID:             config.GlobalSettings.ID,
		connectBackoff:       newAuthBackoff(minConnectInterval, maxConnectInterval),
		readLimit:            MaxMessageSize,
	}
	wc.workSessions = NewWorkSessionRegistry(session, config.GlobalSettings.ID, wc.cancellations.cancel)

	// Local environments (localhost) have no AI signing server, so enforce
	// mode would reject all commands. Auto-downgrade to monitor mode.
	if signing.IsLocalEnv(config.GlobalSettings.ServerURL) && wc.signingMode == "enforce" {
		wc.signingMode = "monitor"
		log.Warn().Msg("Local environment detected, downgrading signing mode to monitor.")
	}

	wc.keyManager = signing.NewKeyManager(
		config.GlobalSettings.AIServerURL,
		config.GlobalSettings.KeyRefreshSecs,
		signing.ResolveAuthEnv(config.GlobalSettings.ServerURL),
		utils.NewHTTPClient(),
	)
	log.Info().Str("mode", wc.signingMode).Msg("Command signature verification enabled.")

	return wc
}

// SetDispatcher sets the dispatcher for handling commands with dispatcher
func (wc *WebsocketClient) SetDispatcher(dispatcher CommandDispatcher) {
	wc.dispatcher = dispatcher
}

// SetPrimaryLink makes link own every connection. Call it before RunForever.
func (wc *WebsocketClient) SetPrimaryLink(link PrimaryLink) {
	wc.link = link
}

// SetOnAuthenticated registers a callback invoked from Serve after
// the first successful ReadMessage of each connection. Firing here rather
// than at dial-time gives the migration watchdog a strong "the new
// workspace really did accept us" signal: an upgrade-then-immediate-close
// scenario (auth rejected by a downstream proxy, rate-limit, etc.) never
// produces a ReadMessage and so never confirms.
//
// The callback must be idempotent — it fires on every reconnect, not only
// the first one. Passing nil clears it. Safe to call from any goroutine.
func (wc *WebsocketClient) SetOnAuthenticated(fn func()) {
	if fn == nil {
		wc.onAuthenticated.Store(nil)
		return
	}
	wc.onAuthenticated.Store(&fn)
}

func (wc *WebsocketClient) conn() *websocket.Conn {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	return wc.Conn
}

// connState returns the current connection with its keepalive state.
func (wc *WebsocketClient) connState() (*websocket.Conn, *connKeepalive) {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	return wc.Conn, wc.keepalive
}

// swapConn returns the replaced conn; the caller must close it.
func (wc *WebsocketClient) swapConn(conn *websocket.Conn) *websocket.Conn {
	return wc.installConn(conn, nil)
}

// installConn makes conn current together with its keepalive state and
// returns the replaced conn; the caller must close it.
func (wc *WebsocketClient) installConn(conn *websocket.Conn, ka *connKeepalive) *websocket.Conn {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	old := wc.Conn
	if conn != nil {
		conn.SetReadLimit(wc.readLimit)
	}
	wc.Conn = conn
	wc.keepalive = ka
	return old
}

// SetReadLimit caps one inbound message on the current connection and on every
// connection after it. Call it before Serve: gorilla reads the limit without a lock.
func (wc *WebsocketClient) SetReadLimit(limit int64) {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	wc.readLimit = limit
	if wc.Conn != nil {
		wc.Conn.SetReadLimit(limit)
	}
}

func (wc *WebsocketClient) currentReadLimit() int64 {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	return wc.readLimit
}

// SetReadDeadline arms the read timeout for the current connection. It reports
// net.ErrClosed when there is no connection to arm.
func (wc *WebsocketClient) SetReadDeadline(t time.Time) error {
	conn := wc.conn()
	if conn == nil {
		return net.ErrClosed
	}
	return conn.SetReadDeadline(t)
}

// RunForever serves the command channel; see Serve.
func (wc *WebsocketClient) RunForever(ctx context.Context) {
	safego.Go("plan-step capability reporting", func() { wc.monitorPlanStepCapabilities(ctx) }, nil)
	wc.Serve(ctx, func(message []byte) bool {
		return wc.commandRequestHandler(message) == outcomeReconnect
	})
}

// deliveryQueueSize is how many messages of a protected installation can wait for
// the one being handled. When it is full the read loop waits too, and the
// connection ends if that outlasts its grant.
const deliveryQueueSize = 64

// delivery is a message that waits for its turn.
type delivery struct {
	conn    *websocket.Conn
	grant   *agentlease.Grant
	message []byte
}

// handleDeliveries runs handle for each message in the order they arrived, so that
// a slow one does not keep the read loop from the messages that renew the grant.
func (wc *WebsocketClient) handleDeliveries(ctx context.Context, queue <-chan delivery, handle func(message []byte) (reconnect bool)) {
	for {
		select {
		case <-ctx.Done():
			return
		case next := <-queue:
			if ctx.Err() != nil {
				return
			}
			func() {
				defer safego.Recover("backhaul message", nil)
				wc.deliveredUnder = next.grant
				if handle(next.message) {
					wc.reconnectAsked.Store(next.conn)
					wc.link.Retire(next.conn, true)
				}
			}()
		}
	}
}

// reconnectAfterRead replaces conn, which can no longer be read.
func (wc *WebsocketClient) reconnectAfterRead(ctx context.Context, conn *websocket.Conn) error {
	if wc.reconnectAsked.CompareAndSwap(conn, nil) {
		return wc.CloseAndReconnectOnRequest(ctx)
	}
	return wc.ReconnectAfterDrop(ctx)
}

// Serve passes each inbound message to handle until ctx ends, pinging and
// redialling a silent connection; handle returns true to ask for a paced
// reconnect. Run one Serve per client.
func (wc *WebsocketClient) Serve(
	ctx context.Context,
	handle func(message []byte) (reconnect bool),
) {
	wc.keepaliveEnabled = true
	if err := wc.Connect(ctx); err != nil {
		return
	}
	var queue chan delivery
	if wc.link != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		queue = make(chan delivery, deliveryQueueSize)
		safego.Go("backhaul messages", func() { wc.handleDeliveries(ctx, queue, handle) }, nil)
	}
	// authenticatedThisConn flips true after the first successful read on
	// the current connection. Cleared by CloseAndReconnect so the next
	// connection has to re-prove itself before onAuthenticated fires.
	authenticatedThisConn := false
	authenticate := func() {
		if authenticatedThisConn {
			return
		}
		authenticatedThisConn = true
		if cb := wc.onAuthenticated.Load(); cb != nil {
			(*cb)()
		}
		if wc.apiSession != nil && wc.dispatcher != nil && scheduler.Rqueue != nil {
			safego.Go("refresh server capabilities", func() { publishServerData(ctx, wc.apiSession, true) }, nil)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		default:
			if wc.link != nil {
				authenticate() // the link returns only admitted connections
			}
			conn, ka := wc.connState()
			if err := conn.SetReadDeadline(time.Now().Add(ka.readTimeout())); err != nil {
				if err = wc.ReconnectAfterDrop(ctx); err != nil {
					return
				}
				authenticatedThisConn = false
				continue
			}
			_, message, err := conn.ReadMessage()
			if err != nil {
				if errors.Is(err, websocket.ErrReadLimit) {
					log.Warn().Int64("read_limit", wc.currentReadLimit()).Msg("Backhaul message exceeded the read limit; reconnecting.")
				}
				if ka.expired(err) {
					err = wc.reconnectAfterSilence(ctx, conn, ka)
				} else {
					err = wc.reconnectAfterRead(ctx, conn)
				}
				if err != nil {
					return
				}
				authenticatedThisConn = false
				continue
			}
			authenticate()
			if wc.link != nil {
				grant, err := wc.link.Receive(ctx, conn, message)
				if err != nil {
					if err = wc.reconnectAfterRead(ctx, conn); err != nil {
						return
					}
					authenticatedThisConn = false
					continue
				}
				if grant != nil {
					// Also when the grant has ended since: the handler knows what still counts.
					select {
					case queue <- delivery{conn, grant, message}:
					case <-ctx.Done():
					}
				}
				continue
			}
			if handle(message) {
				if err := wc.CloseAndReconnectOnRequest(ctx); err != nil {
					return
				}
				authenticatedThisConn = false
			}
		}
	}
}

func (wc *WebsocketClient) SendPingQuery() error {
	pingQuery := map[string]string{"query": "ping"}
	err := wc.WriteJSON(pingQuery)
	if err != nil {
		return err
	}

	return nil
}

func (wc *WebsocketClient) SendPongResponse() error {
	pongResponse := map[string]string{
		"query":     "pong",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	return wc.WriteJSON(pongResponse)
}

// ReadMessage reads the next message on the current connection. It reports
// net.ErrClosed when there is no connection to read.
func (wc *WebsocketClient) ReadMessage() (messageType int, message []byte, err error) {
	conn := wc.conn()
	if conn == nil {
		return 0, nil, net.ErrClosed
	}
	return conn.ReadMessage()
}

// Connect dials until the connection is established, and returns an error
// only when ctx ends first. Repeated rejections slow it down rather than
// stop it; see connectForever.
func (wc *WebsocketClient) Connect(ctx context.Context) error {
	log.Info().Msgf("Connecting to websocket at %s...", config.GlobalSettings.WSPath)

	dial := wc.dial
	if dial == nil {
		dial = dialWebsocket
	}
	if wc.link != nil {
		open := dial
		dial = func(ctx context.Context, url string, header http.Header) (*websocket.Conn, error) {
			return wc.link.Dial(ctx, url, header, open)
		}
	}

	return connectForever(ctx, wc.connectBackoff, config.GlobalSettings.WSPath, func() error {
		conn, err := dial(ctx, config.GlobalSettings.WSPath, wc.requestHeader)
		if err != nil {
			return err
		}

		var ka *connKeepalive
		if wc.keepaliveEnabled {
			ka = newConnKeepalive()
			watchPongs(conn, ka)
		}

		if old := wc.installConn(conn, ka); old != nil {
			// Already closed on the reconnect path; net.ErrClosed is the expected answer there.
			if err := old.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				log.Debug().Err(err).Msg("Failed to close the connection Connect replaced.")
			}
		}
		if ka != nil {
			interval := keepaliveInterval // read before the goroutine starts: tests reassign it
			safego.Go("backhaul keepalive", func() { wc.sendPings(ctx, conn, ka, interval) }, nil)
		}
		log.Debug().Msg("Backhaul connection established.")
		return nil
	})
}

// sendPings pings conn every interval until conn is closed, stops being the
// current connection, or ctx ends.
func (wc *WebsocketClient) sendPings(ctx context.Context, conn *websocket.Conn, ka *connKeepalive, interval time.Duration) {
	pingConn(ctx, conn, ka, interval, wc.conn)
}

// watchPongs makes each pong on conn mark ka and push conn's read deadline
// keepaliveTimeout out. Call it before conn reaches its reader: the handler
// runs inside ReadMessage, on the read loop, so it may arm the read deadline.
// It is bound to conn and ka, so a late pong on a replaced connection can
// never move the deadline of the one that replaced it.
func watchPongs(conn *websocket.Conn, ka *connKeepalive) {
	conn.SetPongHandler(func(string) error {
		ka.pongSeen.Store(true)
		return conn.SetReadDeadline(time.Now().Add(keepaliveTimeout))
	})
}

// goPingConn runs pingConn on its own goroutine under name.
func goPingConn(ctx context.Context, name string, conn *websocket.Conn, ka *connKeepalive, current func() *websocket.Conn) {
	interval := keepaliveInterval // read before the goroutine starts: tests reassign it
	safego.Go(name, func() { pingConn(ctx, conn, ka, interval, current) }, nil)
}

// pingConn pings conn every interval until ka is stopped, current no longer
// returns conn, or ctx ends. A failed ping, such as a write that timed out
// behind a long data write, needs no handling here: the pong it did not earn
// lets the read deadline expire, and the read loop owns reconnecting.
// WriteControl is safe to call alongside the connection's one data writer:
// gorilla/websocket serializes control and data frames on the same lock.
func pingConn(ctx context.Context, conn *websocket.Conn, ka *connKeepalive, interval time.Duration, current func() *websocket.Conn) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ka.closed:
			return
		case <-ticker.C:
		}

		if current() != conn {
			return
		}
		_ = conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(keepaliveWriteWait))
	}
}

// reconnectAfterSilence drops a connection whose peer stopped answering and
// dials a new one. It sends no close frame: on a link that fails in one
// direction only, the frame could still reach Alpacon and read as the agent
// closing on purpose. Call it only from the read loop.
func (wc *WebsocketClient) reconnectAfterSilence(ctx context.Context, conn *websocket.Conn, ka *connKeepalive) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	log.Warn().Msgf("No response from Alpacon for %s; reconnecting.", keepaliveTimeout)

	if wc.link != nil {
		wc.link.Retire(conn, false)
	}
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Debug().Err(err).Msg("Failed to close the unresponsive websocket connection.")
	}
	ka.stop()

	if err := wc.connectBackoff.waitBeforeRedial(ctx); err != nil {
		return err
	}
	return wc.Connect(ctx)
}

// ReconnectAfterDrop closes a connection that failed a read and dials a new
// one, paced by waitAfterDrop. Call it only from the read loop: it drains the
// peer's close reply.
func (wc *WebsocketClient) ReconnectAfterDrop(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	wc.closeAndDrain()

	if err := wc.connectBackoff.waitAfterDrop(ctx); err != nil {
		return err
	}
	return wc.Connect(ctx)
}

// CloseAndReconnect drains the peer's close reply, so it reads the socket:
// call it only from the goroutine that owns the reads.
func (wc *WebsocketClient) CloseAndReconnect(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	wc.closeAndDrain()
	return wc.Connect(ctx)
}

// CloseAndReconnectOnRequest paces a peer-requested reconnect, so a console
// repeating the reconnect query cannot drive an unbounded dial loop.
// Call it only from the read loop: it calls CloseAndReconnect, which owns the reads.
func (wc *WebsocketClient) CloseAndReconnectOnRequest(ctx context.Context) error {
	// A zero lastPeerReconnect makes wait negative, so the first request never pauses.
	if wait := peerReconnectMinInterval - time.Since(wc.lastPeerReconnect); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}

	wc.lastPeerReconnect = time.Now()
	return wc.CloseAndReconnect(ctx)
}

// Close sends a close frame and closes the connection. It does not drain the
// peer's reply: only the read loop may read, and Close runs outside it.
func (wc *WebsocketClient) Close() {
	if wc.link != nil {
		wc.link.Stop()
	}
	wc.closeConn(false)
}

// closeAndDrain also waits for the peer's close reply, so it reads the socket:
// call it only from the goroutine that owns the reads.
func (wc *WebsocketClient) closeAndDrain() {
	wc.closeConn(true)
}

func (wc *WebsocketClient) closeConn(drain bool) {
	conn, ka := wc.connState()
	if conn == nil {
		return
	}
	// Close leaves Conn in place, so the ping goroutine needs telling.
	defer ka.stop()

	if wc.link != nil {
		wc.link.Retire(conn, true)
		return
	}
	err := conn.WriteControl(
		websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(5*time.Second),
	)
	if err != nil {
		log.Debug().Err(err).Msg("Failed to write close message to websocket.")
	} else if drain {
		drainCloseReply(conn)
	}

	// Close unconditionally so a broken connection cannot leak its fd; net.ErrClosed only means the reconnect path already closed it.
	if err = conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Debug().Err(err).Msg("Failed to close websocket connection.")
	}
}

func drainCloseReply(conn *websocket.Conn) {
	// A pong arriving now must not stretch the drain to keepaliveTimeout.
	conn.SetPongHandler(nil)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second)) // the peer only answers a close frame that actually went out
	for {
		if _, _, err := conn.NextReader(); err != nil {
			break
		}
	}
}

func (wc *WebsocketClient) ShutDown() {
	wc.terminalOnce.Do(func() { close(wc.ShutDownChan) })
}

func (wc *WebsocketClient) Restart() {
	wc.terminalOnce.Do(func() { close(wc.RestartChan) })
}

func (wc *WebsocketClient) RestartCollector() {
	select {
	case wc.CollectorRestartChan <- struct{}{}:
	default:
		log.Info().Msg("Collector restart already requested, skipping duplicate signal.")
	}
}

func (wc *WebsocketClient) commandRequestHandler(message []byte) handlerOutcome {
	if len(message) == 0 {
		return outcomeContinue
	}

	msg, err := protocol.ParseMessage(message)
	if err != nil {
		log.Warn().Err(err).Int("size", len(message)).Str("preview", protocol.Preview(message)).
			Msg("Inappropriate message.")
		return outcomeContinue
	}

	if msg.Query == protocol.MessageTypeCommand || msg.Query == protocol.MessageTypeCancel {
		id := ""
		if msg.Command != nil {
			id = msg.Command.ID
		}
		if !meantForAgent(wc.deliveredUnder, message, "command", string(msg.Query), id) {
			return outcomeContinue
		}
	}
	if !wc.deliveredUnder.Live() {
		// It was read in time, but its connection has ended since.
		switch msg.Query {
		case protocol.MessageTypeCommand, protocol.MessageTypePlanStep: // these still get their refusal
		case protocol.MessageTypeCancel: // the server does not repeat it
		default:
			return outcomeContinue
		}
	}

	switch msg.Query {
	case protocol.MessageTypePing:
		// Respond to ping with pong
		if err := wc.SendPongResponse(); err != nil {
			log.Debug().Err(err).Msg("Failed to send pong response.")
		}
	case protocol.MessageTypeCancel:
		if msg.Command != nil {
			wc.cancellations.cancel(msg.Command.ID)
		}
	case protocol.MessageTypePlanStep:
		wc.handlePlanStep(message)
	case protocol.MessageTypeCommand:
		var unrecorded error
		if msg.Command != nil {
			var ignore bool
			if ignore, unrecorded = wc.acceptCommand(msg.Command.ID); ignore {
				return outcomeContinue
			}
		}
		if hasPlanStepFields(message) {
			if msg.Command != nil && msg.Command.ID != "" {
				wc.rejectCommand(msg.Command.ID, "plan_step operands on command envelope", "")
			}
			return outcomeContinue
		}
		if msg.Command == nil {
			log.Warn().Msg("Command message without command data")
			return outcomeContinue
		}

		// Verify signature before ACK
		verification, err := wc.verifyCommandSignature(msg.Command)
		if err != nil {
			// Log the full error chain locally; err.Error() returns only
			// the fixed rejection reason, Unwrap() has the detailed cause.
			var rejection *rejectionError
			if errors.As(err, &rejection) {
				log.Error().Err(rejection.Unwrap()).
					Str("command_id", msg.Command.ID).
					Str("reason", rejection.reason).
					Msg("Command signature verification failed.")
			} else {
				log.Error().Err(err).Str("command_id", msg.Command.ID).
					Msg("Command signature verification failed.")
			}
			wc.rejectCommand(msg.Command.ID, err.Error(), verification)
			return outcomeContinue
		}

		scheduler.Rqueue.Post(fmt.Sprintf(eventCommandAckURL, msg.Command.ID),
			commandVerificationReport{Outcome: verification},
			10,
			time.Time{},
		)

		if unrecorded != nil {
			scheduler.Rqueue.Post(fmt.Sprintf(eventCommandFinURL, msg.Command.ID),
				protocol.NewCommandResponse(false, unrecorded.Error(), 0, 1), 11, time.Time{})
			return outcomeContinue
		}

		if wc.cancellations.wasCancelled(msg.Command.ID) {
			payload := protocol.NewCommandResponse(false, "Command cancelled before execution", 0, 1)
			payload.Cancelled = true
			scheduler.Rqueue.Post(fmt.Sprintf(eventCommandFinURL, msg.Command.ID), payload, 11, time.Time{})
			return outcomeContinue
		}

		data, err := msg.Command.ParseCommandData()
		if err != nil {
			// An overflowing number makes the error quote the literal whole, so it is cut too.
			log.Warn().Str("error", protocol.Preview(err.Error())).Int("size", len(message)).
				Str("preview", protocol.Preview(message)).Msg("Failed to parse command data.")
			return outcomeContinue
		}

		// Use modular handler system
		if wc.dispatcher != nil {
			wc.handleCommand(*msg.Command, *data)
		} else {
			log.Error().Msg("Dispatcher not initialized")
			// Send failure notification
			payload := protocol.NewCommandResponse(false, "Internal error: dispatcher not initialized", 0, 1)
			scheduler.Rqueue.Post(fmt.Sprintf(eventCommandFinURL, msg.Command.ID),
				payload,
				10,
				time.Time{},
			)
		}
	case protocol.MessageTypeQuit:
		log.Debug().Str("reason", protocol.Preview(msg.Reason)).Msg("Quit requested.")
		wc.ShutDown()
	case protocol.MessageTypeReconnect:
		log.Debug().Str("reason", protocol.Preview(msg.Reason)).Msg("Reconnect requested.")
		return outcomeReconnect
	default:
		log.Warn().Int("size", len(message)).Str("query", protocol.Preview(msg.Query)).Msg("Not implemented query.")
	}

	return outcomeContinue
}

// WriteJSON writes data as a JSON frame on the current connection. It reports
// net.ErrClosed when there is no connection to write.
func (wc *WebsocketClient) WriteJSON(data any) error {
	conn := wc.conn()
	if conn == nil {
		return net.ErrClosed
	}
	write := writeJSONWithin
	if wc.link != nil {
		write = wc.link.Send
	}
	if err := write(conn, data); err != nil {
		log.Debug().Err(err).Msgf("Failed to write json data to websocket.")
		return err
	}
	return nil
}

// writeWait bounds one JSON write, so a peer that stops reading cannot hold
// the writer.
const writeWait = 10 * time.Second

// writeJSONWithin writes data on conn, giving up after writeWait. A timed-out
// write leaves conn unable to write again, so it also closes conn: the read
// loop's next read then fails and reconnects, as after a read timeout.
func writeJSONWithin(conn *websocket.Conn, data any) error {
	if err := conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return err
	}
	err := conn.WriteJSON(data)
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			log.Debug().Err(closeErr).Msg("Failed to close the websocket connection after a write timeout.")
		}
	}
	return err
}

// WorkSessions returns the registry that admits this client's governed
// commands; hand it to the ControlClient so control messages reach it.
func (wc *WebsocketClient) WorkSessions() *WorkSessionRegistry {
	return wc.workSessions
}

func (wc *WebsocketClient) handleCommand(command protocol.Command, data protocol.CommandData) {
	wc.submitCommand(command, data, nil)
}

func (wc *WebsocketClient) submitCommand(command protocol.Command, data protocol.CommandData, plan *planStepAdmission) {
	// Create CommandRunner with dispatcher for direct execution
	commandRunner := NewCommandRunner(wc, wc.apiSession, command, data, wc.dispatcher)
	commandRunner.workSessions = wc.workSessions
	commandRunner.planStep = plan

	// Each handler manages its own timeout; safety net prevents leaked goroutines.
	// When PoolDefaultTimeout > 0, ensure it always exceeds the longest handler
	// timeout (ShellTimeout) so handler-level timeouts fire before the safety net.
	// When PoolDefaultTimeout == 0, the safety net is explicitly disabled by config.
	safetyTimeout := time.Duration(config.GlobalSettings.PoolDefaultTimeout) * time.Second
	if safetyTimeout > 0 {
		minSafetyTimeout := common.ShellTimeout + 5*time.Minute
		if safetyTimeout < minSafetyTimeout {
			safetyTimeout = minSafetyTimeout
		}
	}
	baseCtx, cancel := wc.ctxManager.NewContext(safetyTimeout)
	ctx, state := wc.cancellations.register(baseCtx, command.ID)
	ctx = context.WithValue(ctx, cancellationRegistryKey{}, &wc.cancellations)
	commandRunner.finishCancellation = func() (bool, []int) {
		return wc.cancellations.unregister(command.ID, state, plan == nil || plan.consumed)
	}

	refuse := func(reason string) {
		start := time.Now()
		payload := protocol.NewCommandResponse(false, reason, time.Since(start).Seconds(), 1)
		report := func() {
			reportable := plan == nil || plan.canReportFailure(ctx, wc)
			payload.Cancelled, payload.Survivors = commandRunner.finishCancellation()
			if !reportable {
				return
			}
			scheduler.Rqueue.Post(fmt.Sprintf(eventCommandFinURL, command.ID),
				payload,
				10,
				time.Time{},
			)
		}
		if plan != nil {
			if !wc.queuePlanStepRefusal(report) {
				commandRunner.finishCancellation()
			}
		} else {
			report()
		}
	}

	grant, grantErr := wc.deliveredUnder, error(nil)
	if grant == nil {
		grant, grantErr = agentlease.Agent.Current()
	}
	commandRunner.grant = grant
	err := wc.pool.Submit(baseCtx, func() error {
		defer cancel()
		// A command belongs to the connection that delivered it.
		if grantErr != nil || !grant.Live() {
			log.Warn().Str("command_id", command.ID).Msg("Refused a command whose connection ended before it started.")
			refuse("The connection that delivered the command ended before it started.")
			return nil
		}
		// Run the command - it handles result notification internally via defer
		return commandRunner.Run(ctx)
	})

	if err != nil {
		cancel()
		log.Error().Err(err).Msgf("Failed to submit command %s to pool", command.ID)
		refuse(fmt.Sprintf("Failed to submit command: %v", err))
	}
}
