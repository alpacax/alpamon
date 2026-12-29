package runner

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/internal/commandgroup"
	"github.com/alpacax/alpamon/v2/internal/retry"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/internal/sudopolicy"
	"github.com/alpacax/alpamon/v2/pkg/accessoutbox"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/exposure"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// Kinds of tracked processes that may issue sudo through alpamon-pam.
const (
	// TrackerKindWebsh marks an interactive Websh PTY session.
	TrackerKindWebsh = "websh"
	// TrackerKindCommand marks a non-interactive deploy shell Command execution.
	TrackerKindCommand = "command"
)

// SessionInfo tracks a process (Websh PTY or deploy shell Command) that
// alpamon-pam may later encounter by walking the ppid chain. The same map
// holds both kinds of entries so the PAM lookup logic stays single-path.
//
// Exactly one of SessionID or CommandID is populated, determined by Kind:
//   - Kind == TrackerKindWebsh:   SessionID set, CommandID empty.
//   - Kind == TrackerKindCommand: CommandID set, SessionID empty.
//
// Legacy entries created before the Kind field was introduced are treated
// as websh entries for backward compatibility (see effectiveKind).
type SessionInfo struct {
	groupPath    string
	workSession  *workSessionBinding
	processStart uint64
	// leaderStart is the start time of PID when it was registered, 0 when unknown. Unlike
	// processStart it is set for every entry and is not part of the sudo decision.
	leaderStart uint64
	// leaderReused is set once another process is seen under PID, until PID is registered again.
	// Only session events read it; sudo routing does not.
	leaderReused bool
	Kind         string
	SessionID    string
	CommandID    string
	Username     string
	PID          int
	StartedAt    time.Time
	PtyClient    *PtyClient
	Requests     map[string]*SudoRequest
}

// effectiveKind returns the Kind of an entry, defaulting to websh when
// the field is empty (older in-memory entries predating the Kind field).
func (s *SessionInfo) effectiveKind() string {
	if s == nil || s.Kind == "" {
		return TrackerKindWebsh
	}
	return s.Kind
}

type SudoRequest struct {
	completionOnce sync.Once
	closeOnce      sync.Once
	writer         *sudoInstanceWriter
	owner          *SessionInfo
	workSession    *workSessionBinding
	fence          context.Context
	Connection     net.Conn
	// Request is kept whole so whoever finalizes it can answer with the fields
	// the PAM client sent.
	Request SudoApprovalRequest
	// argsHash is zero when the request has no validated argument list.
	argsHash [sha256.Size]byte

	// writeMu serializes writes to Connection: the waiter's interim frame and
	// the taker's final response may race. final, guarded by writeMu, marks
	// that the final response went out (or the connection was given up), after
	// which nothing more may be written.
	writeMu sync.Mutex
	final   bool
	// hold is set under am.mu once the server answered that the request waits
	// for an approval decision. Nil for every other request.
	hold *sudoHold

	// done is this request's own completion channel: whoever takes the request
	// signals it once it is done with the connection. It belongs to the instance,
	// not to the request id, because the id is the sudo pid, which the kernel
	// reuses: a signal or cleanup looked up by id could reach a newer request.
	// Capacity 1 is load-bearing: signalCompletion sends without blocking, so an
	// unbuffered channel drops a signal that beats the waiter's select.
	done chan struct{}
	// displaced, guarded by am.mu, marks a request a newer one with the same id
	// pushed out of the registry. Its sudo process is gone (the kernel reused
	// its pid), so nothing is written to it.
	displaced bool
	// nonceBound is guarded by am.mu and set by the POST acknowledgement.
	nonceBound bool
	// posting, guarded by am.mu, marks a request whose post has not been
	// answered yet: whether the server holds it is still unknown, so a verdict
	// that arrives now is parked in early until settlePost classifies the post.
	posting bool
	early   []SudoApprovalResponse
}

// maxEarlyVerdicts bounds the verdicts parked on one request while its post is
// in flight.
const maxEarlyVerdicts = 4

// newSudoRequest is the one way to build a registered request, so every
// instance carries its own completion channel.
func newSudoRequest(conn net.Conn, req SudoApprovalRequest) *SudoRequest {
	return &SudoRequest{Connection: conn, Request: req, done: make(chan struct{}, 1)}
}

type SudoApprovalRequest struct {
	ApprovalNonce string `json:"approval_nonce,omitempty"`
	RequestID     string `json:"request_id"`
	Type          string `json:"type"`
	Username      string `json:"username"`
	Groupname     string `json:"groupname"`
	PID           int    `json:"pid"`
	PPID          int    `json:"ppid"`
	Command       string `json:"command"`
	IsAlpconUser  bool   `json:"is_alpacon_user"`
	SessionID     string `json:"session_id,omitempty"`
	CommandID     string `json:"command_id,omitempty"`
	// RunasUser is the OS user sudo will run the command as, as the approval
	// plugin reports it (a user name, or "#<uid>"). Forwarded unchanged to the
	// server; omitted when the client does not send it.
	RunasUser string `json:"runas_user,omitempty"`
	// HoldCapable reports that the client can show a pending approval and keep
	// waiting for the decision. Forwarded unchanged to the server; only a request
	// that carried it may receive an interim frame.
	HoldCapable bool `json:"hold_capable,omitempty"`
}

type SudoApprovalResponse struct {
	ApprovalNonce   string `json:"approval_nonce,omitempty"`
	RequestID       string `json:"request_id"`
	Type            string `json:"type"`
	Username        string `json:"username"`
	Groupname       string `json:"groupname"`
	PID             int    `json:"pid"`
	PPID            int    `json:"ppid"`
	Command         string `json:"command"`
	IsAlpconUser    bool   `json:"is_alpacon_user"`
	SessionID       string `json:"session_id,omitempty"`
	CommandID       string `json:"command_id,omitempty"`
	Approved        bool   `json:"approved"`
	Reason          string `json:"reason"`
	Hint            string `json:"hint,omitempty"`
	ApprovalRequest string `json:"approval_request,omitempty"`
	// ErrorCode is an optional machine-readable denial code (e.g.
	// SUDO_NO_WORKSESSION_POLICY) from alpacon-server. Its value is forwarded
	// unchanged to the auth socket so the PAM module / approval plugin can show
	// a specific reason. omitempty omits the key when the server doesn't send
	// it, keeping older socket clients unaffected.
	ErrorCode string `json:"error_code,omitempty"`
}

type MFAResponse struct {
	RequestID    string `json:"request_id"`
	SessionID    string `json:"session_id"`
	Username     string `json:"username"`
	Groupname    string `json:"groupname"`
	PID          int    `json:"pid"`
	PPID         int    `json:"ppid"`
	IsAlpconUser bool   `json:"is_alpacon_user"`
	Success      bool   `json:"success"`
}

type BaseRequest struct {
	Type string `json:"type"`
	PID  int    `json:"pid"`
}

type IsAlpconRequest struct {
	Type      string `json:"type"`
	Username  string `json:"username"`
	Groupname string `json:"groupname"`
	PID       int    `json:"pid"`
	PPID      int    `json:"ppid"`
}

type IsAlpconResponse struct {
	UnmatchedSession bool   `json:"unmatched_session,omitempty"`
	SSSDUnconfigured bool   `json:"sssd_unconfigured,omitempty"`
	Type             string `json:"type"`
	Username         string `json:"username"`
	Groupname        string `json:"groupname"`
	PID              int    `json:"pid"`
	PPID             int    `json:"ppid"`
	IsAlpconUser     bool   `json:"is_alpacon_user"`
}

type AuthManager struct {
	socketMu       sync.Mutex
	sockets        map[net.Conn]*acceptedAuthSocket
	socketsStopped bool
	// checkedSudo holds positive checks and observed live ownership under mu.
	checkedSudo     map[int]checkedSudoRecord
	sudoStopped     bool                              // guarded by mu
	pendingStarts   map[*pendingCommandStart]struct{} // guarded by mu
	commandOwners   map[string]*SessionInfo           // guarded by mu
	startChanged    chan struct{}                     // guarded by mu
	mu              sync.RWMutex
	ctx             context.Context
	cancel          context.CancelFunc
	pidToSessionMap map[int]*SessionInfo
	controlClient   *ControlClient
	listener        net.Listener  // guarded by socketMu
	acceptDone      chan struct{} // guarded by socketMu
	// peerCreds reads the kernel's view of an auth.sock peer; nil drops every connection.
	peerCreds         func(net.Conn) (peerCred, error)
	session           *scheduler.Session
	policyUID         int
	policyWrite       func(bool, int) error
	policyMu          sync.Mutex
	policyDirty       bool
	systemdGroup      string
	systemdPID1       bool
	blockLocalSudo    bool
	detectLocalAccess bool
	// outbox holds non-Alpacon access events until the server has them. Set
	// once by UseAccessEventStore before Start; nil means events are dropped.
	outbox *accessEventOutbox
	// sessionRepeats drops a session event the PAM stack sent twice for one
	// login. It has its own lock, so intake never takes mu for it.
	sessionRepeats sessionEventRepeats
	// endedHolds remembers waits that ended without a server verdict, so a late
	// verdict for one is not applied to a new request that reuses its id.
	// Guarded by mu; created on first use.
	endedHolds map[string][]endedHold
	// endedHoldLimit overrides the total cap in tests; zero uses maxEndedHolds.
	endedHoldLimit int
	// endedExpiryQueue is ordered by the fixed TTL; refreshed entries leave stale
	// entries behind until expiry or compaction. All fields are guarded by mu.
	endedExpiryQueue []endedExpiry
	endedCount       int
	// saturatedEndedIDs retains an expiry for ids whose ending details exceeded
	// either record limit. Guarded by mu.
	saturatedEndedIDs map[string]time.Time
}

const (
	authRetryInitialInterval = 1 * time.Second
	authRetryMaxInterval     = 10 * time.Second
	authRetryTimeout         = 25 * time.Second // Less than PAM 30s timeout
	// authSocketWriteTimeout bounds every write to auth.sock. Session teardown and
	// Command registration deny leftover requests inline, so a peer that stopped
	// reading must not stall them.
	authSocketWriteTimeout = 5 * time.Second
	// authSocketHandoverTimeout outlives one bounded write, which is all a taker
	// needs before it signals. A longer silence means the signal is never coming.
	authSocketHandoverTimeout = authSocketWriteTimeout + time.Second
	// Four 256-byte PAM strings can reach about 6.5 KB with 6:1 JSON escaping.
	// PAM checks this limit after JSON escaping so the login envelope still fits.
	authSocketReadBufferSize = 8192
	// sudoApprovalResponseTimeout is how long a request the server did not hold
	// waits for its verdict after the post.
	sudoApprovalResponseTimeout = 30 * time.Second
)

var (
	authManager     *AuthManager
	authManagerOnce sync.Once
)

func newAuthManager(session *scheduler.Session, root fs.FS) *AuthManager {
	return &AuthManager{
		pidToSessionMap: make(map[int]*SessionInfo),
		session:         session,
		peerCreds:       peerCredentials,
		systemdPID1:     utils.SystemdBooted(root),
	}
}

func GetAuthManager(controlClient *ControlClient, session *scheduler.Session) *AuthManager {
	authManagerOnce.Do(func() {
		authManager = newAuthManager(session, os.DirFS("/"))
		if group := commandgroup.SessionPath(os.Getpid()); utils.HasSystemd() && filepath.Base(group) == "alpamon.service" {
			authManager.systemdGroup = group
		}
		if runtime.GOOS != "windows" {
			settings := config.GlobalSettings
			registration := config.ServerConfig{
				URL: settings.ServerURL,
				ID:  settings.ID,
				Key: settings.Key,
			}
			authManager.loadLocalSudoPolicy(filepath.Join(utils.DataDir(), sudopolicy.Filename), settings.ConfigPath, sudopolicy.RetryPath(utils.RunDir()), registration)
		}
	})

	if authManager.controlClient == nil {
		authManager.controlClient = controlClient
	}

	if authManager.session == nil && session != nil {
		authManager.session = session
	}

	return authManager
}

func (am *AuthManager) UpdateDetectLocalAccess(value bool) {
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.detectLocalAccess == value {
		return
	}
	am.detectLocalAccess = value
	log.Info().Bool("detect_local_access", value).Msg("Updated detect_local_access setting")
}

// UseAccessEventStore gives the manager the store to hold access events in
// until the server has them. Call it once, before Start.
func (am *AuthManager) UseAccessEventStore(store accessoutbox.Store) {
	if store == nil {
		return
	}
	am.outbox = newAccessEventOutbox(store, am.postAccessEvent)
}

// NotifyServerReachable tells the access event outbox that the server answered
// again, so events held through an outage go out without waiting out the
// backoff. Safe to call from any goroutine, and before Start.
func (am *AuthManager) NotifyServerReachable() {
	if am.outbox != nil {
		am.outbox.notifyReachable()
	}
}

func (am *AuthManager) Start(ctx context.Context) {
	commandgroup.CleanupEmpty()
	am.ctx, am.cancel = context.WithCancel(ctx)

	// Started ahead of the listener, so events held from a previous run are
	// delivered even if the socket cannot be opened.
	if am.outbox != nil {
		am.outbox.start(am.ctx)
	}

	if err := am.startSocketListener(am.ctx); err != nil {
		log.Error().Err(err).Msg("Failed to start socket listener")
		return
	}

	log.Info().Msg("Auth Manager started successfully")

	<-am.ctx.Done()
	log.Info().Msg("Auth Manager stopped")
}

func (am *AuthManager) startSocketListener(ctx context.Context) error {
	socketPath := filepath.Join(utils.RunDir(), "auth.sock")
	socketDir := filepath.Dir(socketPath)

	// Ensure socket directory exists as a fallback when systemd-tmpfiles
	// has not run yet (e.g., service restart after package upgrade without reboot).
	if err := os.MkdirAll(socketDir, 0750); err != nil {
		return fmt.Errorf("failed to create socket directory %q: %w", socketDir, err)
	}

	listener, err := listenAuthSocket(socketPath)
	if err != nil {
		return fmt.Errorf("socket listen error: %w", err)
	}

	log.Info().Msgf("Auth socket created at %s", socketPath)

	am.socketMu.Lock()
	if am.socketsStopped {
		am.socketMu.Unlock()
		return listener.Close()
	}
	acceptDone := make(chan struct{})
	am.listener, am.acceptDone = listener, acceptDone
	am.socketMu.Unlock()
	defer close(acceptDone)
	log.Info().Msg("Auth socket listener started")

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			unixConn, err := listener.Accept()
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return nil
				}
				log.Warn().Err(err).Msg("Socket accept error")
				continue
			}

			am.trackAuthSocket(unixConn)
			safego.Go("auth socket", func() {
				am.handleSudoRequest(unixConn)
			}, nil)
		}
	}
}

func (am *AuthManager) trackAuthSocket(conn net.Conn) {
	am.socketMu.Lock()
	defer am.socketMu.Unlock()
	if am.sockets == nil {
		am.sockets = make(map[net.Conn]*acceptedAuthSocket)
	}
	am.sockets[conn] = &acceptedAuthSocket{done: make(chan struct{}), read: make(chan struct{}), handed: make(chan struct{})}
}

func (am *AuthManager) untrackAuthSocket(conn net.Conn) {
	am.socketMu.Lock()
	defer am.socketMu.Unlock()
	if socket := am.sockets[conn]; socket != nil {
		delete(am.sockets, conn)
		close(socket.done)
	}
}

// sendSudoRequestWithRetry posts the request and returns the body of the
// last answer, which says whether the server holds the request on success.
func (am *AuthManager) sendSudoRequestWithRetry(sudoRequest *SudoRequest, args []string) ([]byte, error) {
	var body []byte
	req := sudoRequest.Request
	payload := struct {
		SudoApprovalRequest
		Args *[]string `json:"args,omitempty"`
	}{SudoApprovalRequest: req}
	if args != nil {
		payload.Args = &args
	}
	err := am.postWithRetry(sudoApprovalURL(req), payload, func(answer []byte) {
		body = answer
		am.bindPostAnswer(sudoRequest, answer)
	})
	return body, err
}

// postWithRetry posts payload to url until a 2xx answer or authRetryTimeout,
// calling onAnswer for every received answer before deciding whether to retry.
func (am *AuthManager) postWithRetry(url string, payload any, onAnswer func([]byte)) error {
	b := &retry.ExponentialBackoff{
		InitialInterval: authRetryInitialInterval,
		MaxInterval:     authRetryMaxInterval,
		MaxElapsedTime:  authRetryTimeout,
	}

	ctx, cancel := context.WithTimeout(am.ctx, authRetryTimeout)
	defer cancel()

	return retry.Retry(ctx, b, am.createSendOperation(ctx, url, payload, onAnswer))
}

// sudoApprovalURL is the endpoint a sudo request is posted to. Deploy shell
// (Command) sudo requests go to the session-less endpoint so the server can
// resolve the IAM user via command_id.
func sudoApprovalURL(req SudoApprovalRequest) string {
	if req.CommandID != "" && req.SessionID == "" {
		return "/api/sudo/approval/"
	}
	return fmt.Sprintf("/api/websh/sessions/%s/sudo-approval/", req.SessionID)
}

func (am *AuthManager) createSendOperation(ctx context.Context, url string, payload any, onAnswer func([]byte)) func() error {
	return func() error {
		select {
		case <-ctx.Done():
			return retry.Permanent(ctx.Err())
		default:
			if am.session == nil {
				return fmt.Errorf("HTTP session not available")
			}

			resp, statusCode, err := am.session.Post(url, payload, scheduler.DefaultRequestTimeout)
			if onAnswer != nil {
				onAnswer(resp)
			}
			if err != nil {
				log.Warn().Err(err).Str("url", url).Msg("Failed to send sudo request via REST API, will retry")
				return err
			}

			if statusCode < 200 || statusCode >= 300 {
				log.Warn().Int("status_code", statusCode).Str("url", url).Msgf("Sudo request failed with status %d, will retry", statusCode)
				return fmt.Errorf("sudo request failed with status code: %d", statusCode)
			}

			log.Debug().Str("url", url).Msg("Sudo request sent successfully via REST API")
			return nil
		}
	}
}

// lookupSessionLocked resolves a sudo request to its tracked session. It prefers
// the caller's session ID (sid)—shared by every process in the Websh or command
// session, so it survives the shell exec'ing sudo and any intermediate
// processes between the shell and sudo—and falls back to the direct parent-pid
// lookup for sessions whose registered leader is the caller's parent. The caller
// must hold am.mu (read or write).
func (am *AuthManager) lookupSessionLocked(sid int, sidOK bool, parentPID int) (*SessionInfo, bool) {
	if sidOK {
		if session, exists := am.pidToSessionMap[sid]; exists {
			return session, true
		}
	}
	session, exists := am.pidToSessionMap[parentPID]
	return session, exists
}

type sudoIdentityResolver func(pid, parent int, binding sudoPeerBinding) sudoIdentity

// authRequestDenial omits identity because the request could not be classified.
type authRequestDenial struct {
	Type     string `json:"type"`
	Approved bool   `json:"approved"`
	Reason   string `json:"reason"`
}

// authReplyConn records the first write attempt, including partial writes.
type authReplyConn struct {
	net.Conn
	started atomic.Bool
}

func (c *authReplyConn) Write(data []byte) (int, error) {
	c.started.Store(true)
	return c.Conn.Write(data)
}

func (am *AuthManager) handleSudoRequest(unixConn net.Conn) {
	am.handleSudoRequestWithIdentity(unixConn, sudoIdentityFor, sessionID)
}

func (am *AuthManager) handleSudoRequestWithIdentity(unixConn net.Conn, resolve sudoIdentityResolver, releaseSID ...func(int) (int, bool)) {
	// This runs on every PAM session open, so an unrecovered panic here would
	// take the whole agent down from the login path.
	defer safego.Recover("auth socket request", nil)
	am.socketMu.Lock()
	socket := am.sockets[unixConn]
	am.socketMu.Unlock()
	if socket != nil {
		defer am.untrackAuthSocket(unixConn)
	}
	writerOwnsClose := false
	defer func() {
		if !writerOwnsClose {
			_ = unixConn.Close()
		}
	}()

	reply := &authReplyConn{Conn: unixConn}
	defer safego.Recover("auth socket response", func() {
		if !writerOwnsClose && !reply.started.Load() {
			writeAuthRequestDenial(reply, "Communication error")
		}
	})
	reader := &io.LimitedReader{R: unixConn, N: authRequestDrainLimit}
	deny := func(reason string) {
		drainRejectedAuthRequest(unixConn, reader)
		writeAuthRequestDenial(reply, reason)
	}
	peer, ok := am.verifyPeer(unixConn)
	if !ok {
		deny("No Authority")
		return
	}

	var binding sudoPeerBinding
	if !peer.skipPIDCheck {
		peerBinding, closeHandle := sudoPeerHandle(unixConn, peer.pid)
		defer closeHandle()
		binding = peerBinding
	}

	frame, err := readAuthRequest(reader, func() {
		_ = unixConn.SetReadDeadline(time.Now().Add(authRequestReadTimeout))
	})
	_ = unixConn.SetReadDeadline(time.Time{})
	if socket != nil {
		socket.readAt = time.Now()
		close(socket.read)
	}
	if err != nil {
		log.Warn().Msg("Failed to read sudo request")
		if errors.Is(err, errAuthFrameTooLarge) {
			deny(errAuthFrameTooLarge.Error())
		} else {
			deny("Invalid sudo_approval_request")
		}
		return
	}

	var baseReq struct {
		BaseRequest
		sudoArgumentFields
	}
	if err := json.Unmarshal(frame, &baseReq); err != nil {
		log.Warn().Msg("Invalid JSON request")
		deny("Invalid sudo_approval_request")
		return
	}

	if baseReq.Type == "" {
		log.Warn().Msg("Missing or invalid type field")
		deny("Invalid sudo_approval_request")
		return
	}

	if !peer.skipPIDCheck && baseReq.PID != peer.pid {
		log.Warn().
			Int("peer_pid", peer.pid).
			Int("peer_uid", peer.uid).
			Int("claimed_pid", baseReq.PID).
			Msg("Auth socket request claims a pid other than the peer process; denying it")
		deny("No Authority")
		return
	}

	var isAlpconReq IsAlpconRequest
	var approvalReq SudoApprovalRequest
	var approvalArgs []string
	switch baseReq.Type {
	case "check_user":
		if err := json.Unmarshal(frame, &isAlpconReq); err != nil {
			log.Warn().Msg("Invalid is_alpcon_request")
			deny("Invalid sudo_approval_request")
			return
		}
	case "sudo_approval":
		err := json.Unmarshal(frame, &approvalReq)
		if err != nil || approvalReq.RequestID != strconv.Itoa(approvalReq.PID) {
			log.Warn().Msg("Invalid sudo_approval_request")
			drainRejectedAuthRequest(unixConn, reader)
			am.sendSudoApprovalResponse(reply, approvalReq, false, "Invalid sudo_approval_request", "")
			return
		}
		if len(baseReq.Args) != 0 && string(baseReq.Command) != "null" {
			approvalArgs = decodeSudoArgs(baseReq.Args)
			switch {
			case len(baseReq.Command) == 0:
				if approvalArgs == nil {
					deny("Invalid sudo_approval_request")
					return
				}
				approvalReq.Command = strings.Join(approvalArgs, " ")
			case approvalArgs != nil && strings.Join(approvalArgs, " ") != approvalReq.Command:
				approvalArgs = nil
				log.Debug().Msg("Dropped sudo args because they disagree with the command")
			}
		}
	case "session_event":
		var event SessionEventRequest
		if err := json.Unmarshal(frame, &event); err != nil || !event.complete() {
			drainRejectedAuthRequest(unixConn, reader)
		}
	}
	requestCtx, cancel := context.WithCancel(am.sudoRequestContext())
	defer cancel()
	if conn, ok := unixConn.(*net.UnixConn); ok && runtime.GOOS == "linux" && (baseReq.Type == "check_user" || baseReq.Type == "sudo_approval") {
		// The protocol carries one request per connection. A client that
		// disconnects while waiting for publication has abandoned its request.
		safego.Go("sudo client disconnect", func() {
			var extra [1]byte
			_, _ = conn.Read(extra[:])
			if sudoClientDisconnected(conn) {
				cancel()
			}
		}, cancel)
	}

	switch baseReq.Type {
	case "check_user":
		identity, session, managed, _, abandoned := am.selectSudoRequestFor(requestCtx, isAlpconReq.PID, isAlpconReq.PPID, binding, resolve, releaseSID, true)
		if am.sudoStopped {
			am.mu.Unlock()
			owner, blockLocal := am.releaseAuthOwner(isAlpconReq.PID, isAlpconReq.PPID, binding, resolve, releaseSID)
			unmatched := owner == nil && (managed || blockLocal ||
				am.retiredCommandGroup(identity, false) || am.ownsSudoGroup(identity))
			am.sendSudoCheck(reply, isAlpconReq, owner, unmatched, identity)
			return
		}
		if abandoned {
			am.mu.Unlock()
			writeAuthRequestDenial(reply, "Request abandoned")
			return
		}
		// PAM uses a positive check to request server approval even if the
		// optional process record cannot be retained.
		matched := session != nil
		positive := matched && session.groupPath != "" && !identity.legacy && !identity.releaseFallback
		var observed *SessionInfo
		if !matched && managed {
			observed = am.sudoObservationOwnerLocked(identity, session)
		}
		blockLocal := am.blockLocalSudo
		am.mu.Unlock()
		if positive {
			am.rememberSudoObservation(isAlpconReq.PID, identity, session, true)
		} else if observed != nil {
			am.rememberSudoObservation(isAlpconReq.PID, identity, observed, false)
		}
		unmatched := !matched && (managed || blockLocal || am.ownsSudoGroup(identity))
		am.sendSudoCheck(reply, isAlpconReq, session, unmatched, identity)

	case "sudo_approval":
		am.handleBoundSudoApprovalRequest(requestCtx, approvalReq, approvalArgs, reply, binding, resolve, func(req *SudoRequest) {
			writerOwnsClose = true
			if socket != nil {
				socket.writer = req.writer
				close(socket.handed)
			}
		}, releaseSID...)

	case "session_event":
		am.handleSessionEvent(frame, reply)

	default:
		log.Warn().Msg("Unknown request type")
		deny("Invalid sudo_approval_request")
	}
}

func writeAuthRequestDenial(conn net.Conn, reason string) {
	response := authRequestDenial{Type: "sudo_approval_response", Reason: reason}
	if _, err := writeSudoDenial(conn, response, func() { _ = conn.Close() }); err != nil {
		logSudoResponseWriteError(err, "")
	}
}

// verifyPeer reports the peer process when it may use auth.sock.
func (am *AuthManager) verifyPeer(conn net.Conn) (peerCred, bool) {
	if am.peerCreds == nil {
		log.Error().Msg("Auth socket peer check is not configured; denying request")
		return peerCred{}, false
	}
	peer, err := am.peerCreds(conn)
	if err != nil {
		log.Warn().Err(err).Msg("Failed to read auth socket peer credentials; denying request")
		return peerCred{}, false
	}
	if !peerUIDAllowed(peer.uid, os.Geteuid()) {
		log.Warn().Int("peer_uid", peer.uid).Msg("Auth socket peer is neither root nor the agent user; denying request")
		return peerCred{}, false
	}
	return peer, true
}

// handleSudoApprovalRequest answers one sudo_approval request, parking the
// caller's goroutine until the server replies or the wait times out. Closing
// unixConn is the caller's job.
func (am *AuthManager) handleBoundSudoApprovalRequest(requestCtx context.Context, sudoApprovalReq SudoApprovalRequest, args []string, unixConn net.Conn, binding sudoPeerBinding, resolve sudoIdentityResolver, handoff func(*SudoRequest), releaseSID ...func(int) (int, bool)) {
	var nonce [16]byte
	rand.Read(nonce[:])
	var argsHash [sha256.Size]byte
	if args != nil {
		argsHash = hashSudoFields(args...)
	}
	identity, session, managed, fence, abandoned := am.selectSudoRequest(requestCtx, sudoApprovalReq.PID, sudoApprovalReq.PPID, binding, resolve, releaseSID)
	if am.sudoStopped {
		am.mu.Unlock()
		owner, blockLocal := am.releaseAuthOwner(sudoApprovalReq.PID, sudoApprovalReq.PPID, binding, resolve, releaseSID)
		managed = managed || owner == nil && am.ownsSudoGroup(identity)
		sudoApprovalReq.IsAlpconUser = owner != nil || managed
		switch {
		case owner != nil:
			switch owner.effectiveKind() {
			case TrackerKindCommand:
				sudoApprovalReq.SessionID, sudoApprovalReq.CommandID = "", owner.CommandID
			case TrackerKindWebsh:
				sudoApprovalReq.SessionID, sudoApprovalReq.CommandID = owner.SessionID, ""
			}
			am.sendSudoApprovalResponse(unixConn, sudoApprovalReq, false, "Communication error", "")
		case managed || blockLocal || am.retiredCommandGroup(identity, false):
			am.sendSudoApprovalResponse(unixConn, sudoApprovalReq, false, "No Authority", "")
		default:
			am.sendLocalSudoApproval(unixConn, sudoApprovalReq, identity)
		}
		return
	}
	if abandoned {
		am.mu.Unlock()
		am.sendSudoApprovalResponse(unixConn, sudoApprovalReq, false, "Request abandoned", "")
		return
	}
	var observed *SessionInfo
	if managed && (session == nil || session.groupPath != "") {
		observed = am.sudoObservationOwnerLocked(identity, session)
	}
	blockLocalSudo := am.blockLocalSudo
	if session == nil {
		// No tracked session owns this request.
		am.mu.Unlock()
		am.rememberSudoObservation(sudoApprovalReq.PID, identity, observed, false)
		managed = managed || am.ownsSudoGroup(identity)
		sudoApprovalReq.IsAlpconUser = managed

		if managed || blockLocalSudo {
			log.Debug().Msgf("Local sudo blocked by policy: %s for user %s", sudoApprovalReq.RequestID, sudoApprovalReq.Username)
			am.sendSudoApprovalResponse(unixConn, sudoApprovalReq, false, "No Authority", "")
			return
		}
		am.sendLocalSudoApproval(unixConn, sudoApprovalReq, identity)
		return
	}

	// Alpacon user: pidToSessionMap
	sudoApprovalReq.IsAlpconUser = true
	kind := session.effectiveKind()
	switch kind {
	case TrackerKindCommand:
		sudoApprovalReq.SessionID = ""
		sudoApprovalReq.CommandID = session.CommandID
	case TrackerKindWebsh:
		// websh (and legacy entries without Kind, normalized by effectiveKind).
		sudoApprovalReq.SessionID = session.SessionID
		sudoApprovalReq.CommandID = ""
	default:
		// Unknown kind: reject explicitly rather than silently misattribute
		// as websh. A future new Kind must be added to the switch.
		am.mu.Unlock()
		log.Warn().Str("kind", kind).Msg("Unknown tracker kind; rejecting sudo")
		am.sendSudoApprovalResponse(unixConn, sudoApprovalReq, false, "Unknown session kind", "")
		return
	}

	// A request still registered under this id belongs to a sudo process that
	// is gone, since its pid now names this one. Push it out first, so no take
	// or cleanup by id can ever reach two instances.
	displaced := am.displaceRequestLocked(sudoApprovalReq.RequestID)

	sudoApprovalReq.ApprovalNonce = hex.EncodeToString(nonce[:])
	sudoRequest := newSudoRequest(unixConn, sudoApprovalReq)
	sudoRequest.argsHash = argsHash

	// One wait per command is enough: a matching command already waiting for a
	// decision is refused here, as the server would refuse it anyway.
	if sudoApprovalReq.HoldCapable && am.liveHoldForLocked(sudoRequest) {
		am.mu.Unlock()
		am.releaseDisplaced(displaced, sudoRequest)
		log.Info().Str("request_id", sudoApprovalReq.RequestID).Msg("sudo command already waits for approval; not forwarding")
		am.sendSudoApprovalResponse(unixConn, sudoApprovalReq, false, "Already waiting", sudoCodeAlreadyWaiting)
		return
	}

	sudoRequest.owner = session
	sudoRequest.posting = true
	am.startSudoWriter(sudoRequest)
	if handoff != nil {
		handoff(sudoRequest)
	}
	defer func() {
		if !sudoRequest.writer.selected.Load() {
			am.finalizeRequest(sudoRequest, "Request ended")
		}
		<-sudoRequest.writer.finished
	}()
	if fence != nil {
		sudoRequest.workSession, sudoRequest.fence = session.workSession, fence
		stop := context.AfterFunc(fence, func() {
			defer safego.Recover("work session sudo denial", nil)
			am.finalizeRequest(sudoRequest, "Work session fenced")
		})
		defer stop()
	}
	session.Requests[sudoApprovalReq.RequestID] = sudoRequest
	am.mu.Unlock()
	am.rememberSudoObservation(sudoApprovalReq.PID, identity, observed, false)
	// Before this request's own post, so the old wait's end reaches the server
	// first and cannot end the wait this request is about to start.
	am.releaseDisplaced(displaced, sudoRequest)

	log.Debug().
		Str("request_id", sudoApprovalReq.RequestID).
		Str("kind", kind).
		Str("session_id", sudoApprovalReq.SessionID).
		Str("command_id", sudoApprovalReq.CommandID).
		Bool("hold_capable", sudoApprovalReq.HoldCapable).
		Msg("Alpacon user sudo request")

	am.mu.RLock()
	registered := am.pidToSessionMap[session.PID] == session &&
		am.findRequestLocked(sudoApprovalReq.RequestID) == sudoRequest
	am.mu.RUnlock()
	if !registered {
		am.awaitTakenRequest(sudoRequest)
		return
	}
	if requestCtx.Err() != nil {
		if !am.finalizeRequest(sudoRequest, "Request abandoned") {
			am.awaitTakenRequest(sudoRequest)
		}
		return
	}
	body, err := am.sendSudoRequestWithRetry(sudoRequest, args)
	var pending *sudoHold
	isPending := false
	if err == nil {
		pending, isPending = parseApprovalPending(body)
		prepareHold(pending, sudoApprovalReq)
	}
	if early, ok := am.settlePost(sudoRequest, pending, body); ok {
		// A verdict arrived while the post was in flight and fits the request
		// as now classified; it is the final answer.
		sudoRequest.queueFinalWrite(sudoFinalWrite{response: early})
		am.awaitTakenRequest(sudoRequest)
		return
	}
	if err != nil {
		log.Error().Err(err).Msg("Failed to send sudo_approval request after retries")
		if !am.finalizeRequest(sudoRequest, "Communication error") {
			am.awaitTakenRequest(sudoRequest)
		}
		return
	}

	log.Debug().Msgf("sudo_approval request sent via REST API, waiting for response...")

	if isPending {
		am.awaitHeldRequest(sudoRequest, pending)
		return
	}

	// Wait for response, timeout, or context cancellation
	select {
	case <-sudoRequest.done:
		// Signaled by whoever took the request: HandleSudoApprovalResponse on a
		// server response, denyPendingRequests on a locally decided deny.
		log.Debug().Str("request_id", sudoApprovalReq.RequestID).Msg("sudo_approval request answered")
	case <-time.After(sudoApprovalResponseTimeout):
		// finalizeRequest's own take under am.mu is what settles the race with the
		// response path; a separate pending check ahead of it would only reopen the
		// gap between the two locks.
		if am.finalizeRequest(sudoRequest, "Response timeout") {
			log.Warn().Msg("sudo_approval response timeout")
		} else {
			log.Debug().Msgf("sudo_approval timeout triggered but request already handled: %s", sudoApprovalReq.RequestID)
			am.awaitTakenRequest(sudoRequest)
		}
	case <-am.ctx.Done():
		log.Debug().Msg("Context cancelled, cleaning up sudo_approval connection")
		if !am.finalizeRequest(sudoRequest, "Service shutdown") {
			am.awaitTakenRequest(sudoRequest)
		}
	}
}

// awaitTakenRequest parks until whoever took this request has answered it. Takers
// signal only once they are done with the connection—after the write and the close
// on the ordinary path, and while unwinding a panicked write, where there is no
// response left to cut—so an earlier return would let the caller's deferred close
// cut a response mid-write and leave PAM an empty body to parse. The bound is there
// because a taker that died before signaling must not strand this goroutine with the
// descriptor open. It parks on the instance's own channel, so a newer request that
// reuses the id can neither release it nor be released in its place.
func (am *AuthManager) awaitTakenRequest(req *SudoRequest) {
	if req.writer != nil {
		<-req.writer.finished
		return
	}
	select {
	case <-req.done:
	case <-time.After(authSocketHandoverTimeout):
		log.Warn().Str("request_id", req.Request.RequestID).Msg("Taken sudo_approval request never signaled completion")
	}
}

// Stop a stalled affirmative write early enough to begin sending a denial.
const sudoDenyWriteReserve = 100 * time.Millisecond

func writeSudoApprovalFrame(conn net.Conn, response SudoApprovalResponse, deadline time.Time) error {
	now := time.Now()
	writeDeadline := now.Add(authSocketWriteTimeout)
	firstDeadline := writeDeadline
	if response.Approved {
		approvalDeadline := writeDeadline
		if !deadline.IsZero() && deadline.Before(approvalDeadline) {
			approvalDeadline = deadline
		}
		cutoff := approvalDeadline.Add(-sudoDenyWriteReserve)
		if now.Before(cutoff) {
			firstDeadline = cutoff
		} else {
			reason := "Work session fenced"
			if deadline.IsZero() {
				reason = context.DeadlineExceeded.Error()
			}
			response.Approved, response.Reason, response.ErrorCode = false, reason, ""
		}
	}
	if !response.Approved {
		_, err := writeSudoDenial(conn, response, func() { _ = conn.Close() })
		return err
	}
	n, err := writeSudoApprovalBytes(conn, response, firstDeadline)
	if err == nil || n != 0 {
		// The released clients reject an incomplete nonempty frame. Appending a
		// second JSON document would corrupt the response.
		return err
	}
	if !response.Approved || sudoSocketClosed(err) {
		return err
	}
	response.Approved, response.Reason, response.ErrorCode = false, "Approval delivery failed", ""
	// A denial can outlive session expiry and gets a separate write window.
	_, denyErr := writeSudoDenial(conn, response, func() { _ = conn.Close() })
	return denyErr
}

func sudoSocketClosed(err error) bool {
	return errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)
}

func writeSudoApprovalBytes(conn net.Conn, response SudoApprovalResponse, deadline time.Time) (int, error) {
	if err := conn.SetWriteDeadline(deadline); err != nil {
		if sudoSocketClosed(err) {
			response.Approved, response.Reason, response.ErrorCode = false, "Approval delivery failed", ""
		} else {
			if response.Approved {
				return 0, err
			}
			timer := time.AfterFunc(time.Until(deadline), func() { _ = conn.Close() })
			defer timer.Stop()
		}
	}
	data, err := json.Marshal(response)
	if err != nil {
		return 0, err
	}
	n, err := conn.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return n, err
}

func (am *AuthManager) sendSudoCheck(conn net.Conn, req IsAlpconRequest, owner *SessionInfo, unmatched bool, id sudoIdentity) {
	response := IsAlpconResponse{
		Type:             "is_alpacon_response",
		Username:         req.Username,
		Groupname:        req.Groupname,
		PID:              req.PID,
		PPID:             req.PPID,
		IsAlpconUser:     owner != nil,
		UnmatchedSession: unmatched,
	}
	if owner == nil && !unmatched {
		denial := id.packageSudoDenial()
		response.UnmatchedSession = denial != ""
		response.SSSDUnconfigured = denial == sssdSudoDenial
	}

	responseJSON, err := json.Marshal(response)
	if err != nil {
		log.Error().Err(err).Msg("Failed to marshal is_alpacon_response")
		return
	}

	if err := conn.SetWriteDeadline(time.Now().Add(authSocketWriteTimeout)); err != nil {
		log.WithLevel(authSocketWriteLevel(err)).Err(err).Msg("Failed to set check response deadline")
		return
	}
	_, err = conn.Write(responseJSON)
	if err != nil {
		log.WithLevel(authSocketWriteLevel(err)).Err(err).Msg("Failed to send is_alpacon_response")
	}
}

// sendSudoApprovalResponse writes the response alpamon itself decided on, for
// every case the alpacon-server does not answer. Closing the connection is the
// caller's job.
//
// errorCode is the machine-readable code the client shows; empty omits the key,
// which is how every response alpamon decided on looked before codes existed.
func (am *AuthManager) sendSudoApprovalResponse(conn net.Conn, req SudoApprovalRequest, approved bool, reason, errorCode string) {
	writeLocalSudoResponse(conn, sudoApprovalResponse(req, approved, reason, errorCode))
}

const sssdSudoDenial = "This host's SSSD isn't configured, so only local sudo rules apply. Ask an admin to grant sudo locally, or use Websh"

func (am *AuthManager) sendLocalSudoApproval(conn net.Conn, req SudoApprovalRequest, id sudoIdentity) {
	reason := id.packageSudoDenial()
	if reason == "" {
		log.Debug().Msgf("Local sudo approved: %s for user %s", req.RequestID, req.Username)
		am.sendSudoApprovalResponse(conn, req, true, "Approved", "")
		return
	}
	response := sudoApprovalResponse(req, false, reason, "")
	// The approval plugin displays the hint and reserves error_code for machine-readable codes.
	response.Hint = reason + ". See https://docs.alpacax.com/use/work-sessions/terminal/troubleshoot-sudo/"
	writeLocalSudoResponse(conn, response)
}

func writeLocalSudoResponse(conn net.Conn, response SudoApprovalResponse) {
	if err := writeSudoApprovalFrame(conn, response, time.Time{}); err != nil {
		logSudoResponseWriteError(err, response.RequestID)
	}
}

func sudoApprovalResponse(req SudoApprovalRequest, approved bool, reason, errorCode string) SudoApprovalResponse {
	return SudoApprovalResponse{
		Type:         "sudo_approval_response",
		Username:     req.Username,
		Groupname:    req.Groupname,
		PID:          req.PID,
		PPID:         req.PPID,
		Command:      req.Command,
		IsAlpconUser: req.IsAlpconUser,
		SessionID:    req.SessionID,
		CommandID:    req.CommandID,
		RequestID:    req.RequestID,
		Approved:     approved,
		Reason:       reason,
		ErrorCode:    errorCode,
	}

}

// authSocketWriteLevel downgrades a client that is already gone to a warning:
// by the time a response reaches a torn-down session, the PAM client has
// usually exited, and the write fails as a broken pipe, a reset, a closed
// socket, or authSocketWriteTimeout expiring on a peer that stopped reading.
func authSocketWriteLevel(err error) zerolog.Level {
	if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
		return zerolog.WarnLevel
	}

	return zerolog.ErrorLevel
}

func logSudoResponseWriteError(err error, requestID string) {
	log.WithLevel(authSocketWriteLevel(err)).Err(err).Str("request_id", requestID).Msg("Failed to send sudo_approval_response")
}

// HandleSudoApprovalResponse waits for delivery when the verdict takes a
// request. The control reader uses dispatchSudoApprovalResponse directly.
func (am *AuthManager) HandleSudoApprovalResponse(response SudoApprovalResponse) error {
	writer, err := am.dispatchSudoApprovalResponse(response)
	if writer == nil || err != nil {
		return err
	}
	<-writer.finished
	return writer.err
}

func (am *AuthManager) dispatchSudoApprovalResponse(response SudoApprovalResponse) (*sudoInstanceWriter, error) {
	log.Info().Str("request_id", response.RequestID).Bool("approved", response.Approved).Msg("Processing sudo_approval response")

	am.mu.Lock()
	sudoRequest := am.findVerdictRequestLocked(response)
	if sudoRequest == nil {
		am.mu.Unlock()
		// Routine after an ending: its waiter already deregistered.
		log.Debug().Str("request_id", response.RequestID).Msg("No pending sudo_approval request for response")
		return nil, fmt.Errorf("no pending sudo_approval request found for request_id: %s", response.RequestID)
	}
	if reason := am.verdictMismatchLocked(response, sudoRequest); reason != "" {
		am.mu.Unlock()
		// A verdict for another request that used the same id (the id is the sudo
		// pid, which the kernel reuses). Applying it would answer the wrong command.
		log.WithLevel(sudoVerdictDropLevel(reason)).
			Str("request_id", response.RequestID).
			Str("session_id", response.SessionID).
			Str("mismatch", reason).
			Msg("Dropped a sudo_approval response that does not match the pending request")
		return nil, fmt.Errorf("sudo_approval response for request_id %s does not match the pending request: %s", response.RequestID, reason)
	}
	if sudoRequest != nil && sudoRequest.posting {
		// Whether the server holds this request is not known yet, so the
		// command a verdict must name is not either: settlePost decides.
		parked := len(sudoRequest.early) < maxEarlyVerdicts
		if parked {
			sudoRequest.early = append(sudoRequest.early, response)
		}
		am.mu.Unlock()
		if !parked {
			log.Warn().Str("request_id", response.RequestID).Msg("Dropped a sudo_approval response: too many arrived before the post was answered")
			return nil, fmt.Errorf("too many sudo_approval responses for request_id %s before its post was answered", response.RequestID)
		}
		log.Debug().Str("request_id", response.RequestID).Msg("sudo_approval response arrived before the post was answered; parked")
		return nil, nil
	}
	// Found and taken in one critical section, so the instance the match was
	// checked against is the one answered.
	if sudoRequest.writer == nil {
		am.startSudoWriter(sudoRequest)
	}
	am.takeInstanceLocked(sudoRequest)
	am.rememberEndedLocked(sudoRequest)
	sudoRequest.queueFinalWrite(sudoFinalWrite{response: response})
	am.mu.Unlock()
	return sudoRequest.writer, nil
}

// deliverVerdict writes the server's verdict to a request the caller took,
// closes it and releases its waiter.
func (am *AuthManager) deliverVerdict(sudoRequest *SudoRequest, response SudoApprovalResponse) error {
	// The take has no owner left to answer it, so every exit from here has to release
	// the waiter—including an early return added later between the take and the write.
	defer am.signalCompletion(sudoRequest)

	// Wait out an interim frame before ordering the final write with control.
	sudoRequest.writeMu.Lock()
	defer sudoRequest.writeMu.Unlock()
	defer sudoRequest.closeConnection()
	sudoRequest.final = true
	if response.Approved && sudoRequest.fence != nil {
		// This read can predate an extension; registering the write reads again.
		_ = sudoRequest.workSession.registry.refreshExpired(sudoRequest.fence, sudoRequest.workSession.attribution.ID)
	}
	ownerInstalled := func() bool {
		am.mu.RLock()
		defer am.mu.RUnlock()
		return sudoRequest.owner == nil || am.pidToSessionMap[sudoRequest.owner.PID] == sudoRequest.owner
	}
	response.ApprovalNonce = ""
	err := writeSudoInstanceVerdict(sudoRequest, &response, ownerInstalled)
	if err != nil {
		logSudoResponseWriteError(err, response.RequestID)
		return err
	}

	log.Info().Str("request_id", response.RequestID).Bool("approved", response.Approved).Str("error_code", response.ErrorCode).Msg("SudoApprovalResponse processed successfully")
	return nil
}

func (am *AuthManager) sudoObservationOwnerLocked(id sudoIdentity, route *SessionInfo) *SessionInfo {
	if !id.process.unified || id.peerState == nil || id.invalid {
		return nil
	}
	owner := route
	if owner == nil {
		for path, candidate := range am.commandOwners {
			if inSudoCommandGroup(id.group, path) {
				owner = candidate
				break
			}
		}
	}
	return owner
}

func (am *AuthManager) sudoOwnerLiveLocked(owner *SessionInfo) bool {
	return am.pidToSessionMap[owner.PID] == owner ||
		owner.groupPath != "" && am.commandOwners[owner.groupPath] == owner
}

// selectSudoRequest freezes the release decision and returns with am.mu held
// so an approval registers against the same mapping instance.
func (am *AuthManager) selectSudoRequest(ctx context.Context, pid, parent int, binding sudoPeerBinding, resolve sudoIdentityResolver, releaseSID []func(int) (int, bool)) (sudoIdentity, *SessionInfo, bool, context.Context, bool) {
	return am.selectSudoRequestFor(ctx, pid, parent, binding, resolve, releaseSID, false)
}

// ownsSudoGroup runs outside mu for requests without a live route. A group
// can require a refusal, but cannot supply an approval route.
func (am *AuthManager) ownsSudoGroup(id sudoIdentity) bool {
	if !am.systemdPID1 || !id.process.unified || id.processUID == "0" ||
		id.invalid || id.releaseFallback || id.group == "" || id.validate == nil ||
		id.process.group == nil || id.process.ownerPath == nil {
		return false
	}
	owner := id.process.ownerPath(id.group)
	if owner == "" {
		return false
	}
	current := id.process.group(id.pid)
	return current == "" || inSudoCommandGroup(current, owner) && id.validate()
}

func (am *AuthManager) retiredCommandGroup(id sudoIdentity, hasLiveOwner bool) bool {
	if am.systemdGroup == "" || id.processUID == "0" {
		return false
	}
	return id.group == am.systemdGroup && !hasLiveOwner || commandgroup.ContainsCommandGroup(am.systemdGroup, id.group)
}

func (am *AuthManager) selectSudoRequestFor(ctx context.Context, pid, parent int, binding sudoPeerBinding, resolve sudoIdentityResolver, releaseSID []func(int) (int, bool), checkOnly bool) (sudoIdentity, *SessionInfo, bool, context.Context, bool) {
	var owner *SessionInfo
	var identity sudoIdentity
	var sid int
	var sidOK bool
	if len(releaseSID) == 0 {
		// Injected identity providers can supply their own release lookup keys.
		identity = resolve(pid, parent, binding)
		am.mu.RLock()
		sid, sidOK, parent = identity.sid, identity.sidOK, identity.parent
		owner, _ = am.lookupSessionLocked(sid, sidOK, parent)
		am.mu.RUnlock()
	} else {
		sid, sidOK = releaseSID[0](pid)
		am.mu.RLock()
		owner, _ = am.lookupSessionLocked(sid, sidOK, parent)
		am.mu.RUnlock()
		identity = resolve(pid, parent, binding)
	}

	if owner == nil && identity.processUID != "0" && !identity.invalid {
		am.waitForSudoGroup(ctx, identity.group)
	}
	peerState := sudoPeerLive
	if identity.peerState != nil {
		peerState = identity.peerState()
	}
	peerGone := identity.invalid || peerState == sudoPeerGone
	confirmedRoot := identity.peerState != nil && peerState == sudoPeerLive && identity.processUID == "0"
	unconfirmedGroup := am.systemdGroup != "" && (identity.group == "" && !confirmedRoot || identity.releaseFallback || peerState == sudoPeerUnknown || peerGone)
	disconnected := ctx.Err() != nil && am.sudoRequestContext().Err() == nil
	groupOwner, groupEvidence, record := am.lockValidatedSudoEvidence(pid, identity)
	if disconnected || peerGone {
		return identity, nil, unconfirmedGroup, nil, true
	}
	if owner == nil {
		// Only the release SID or direct parent may establish a route.
		owner, _ = am.lookupSessionLocked(sid, sidOK, parent)
	}
	liveOwner := owner != nil && am.pidToSessionMap[owner.PID] == owner
	if groupOwner == nil && am.retiredCommandGroup(identity, liveOwner) {
		return identity, nil, true, nil, false
	}
	// A tracked owner proceeds to approval for its lifecycle checks.
	if checkOnly && owner != nil {
		return identity, owner, true, nil, false
	}
	if owner != nil && (!liveOwner || ctx.Err() != nil) {
		return identity, nil, true, nil, false
	}

	recordConflict := record.owner != nil && record.owner != owner &&
		(record.positive || am.sudoOwnerLiveLocked(record.owner))
	if owner == nil {
		managed := unconfirmedGroup || identity.processUID != "0" && (groupEvidence || recordConflict)
		return identity, nil, managed, nil, false
	}
	if groupOwner != nil && groupOwner != owner || recordConflict {
		return identity, nil, true, nil, false
	}
	// An unplaced owner uses the ordinary release delivery path.
	if owner.groupPath == "" || owner.workSession == nil {
		return identity, owner, true, nil, false
	}

	am.mu.Unlock()
	fence := owner.workSession.sudoFence()
	am.mu.Lock()
	if ctx.Err() != nil && am.sudoRequestContext().Err() == nil {
		return identity, nil, false, nil, true
	}
	if fence == nil || fence.Err() != nil || am.pidToSessionMap[owner.PID] != owner || ctx.Err() != nil {
		return identity, nil, true, nil, false
	}
	return identity, owner, true, fence, false
}

// waitForSudoGroup observes only publication state under am.mu. Process
// evidence is gathered after the wait and cannot promote a release miss.
func (am *AuthManager) waitForSudoGroup(ctx context.Context, group string) {
	if group == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, commandRegistrationTimeout)
	defer cancel()
	am.mu.Lock()
	for ctx.Err() == nil && am.commandStartPendingLocked(group) {
		if owner, _ := am.groupRouteLocked(group); owner != nil {
			break
		}
		if am.startChanged == nil {
			am.startChanged = make(chan struct{})
		}
		changed := am.startChanged
		am.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-changed:
		}
		am.mu.Lock()
	}
	am.mu.Unlock()
}

// lockValidatedSudoEvidence drops am.mu around every observation and returns
// only evidence from the same map entries. It returns with am.mu held.
func (am *AuthManager) lockValidatedSudoEvidence(pid int, id sudoIdentity) (*SessionInfo, bool, checkedSudoRecord) {
	am.mu.Lock()
	for {
		owner, matched := am.groupRouteLocked(id.group)
		var ownerSnapshot SessionInfo
		if owner != nil {
			ownerSnapshot = *owner
		}
		record := am.checkedSudo[pid]
		am.mu.Unlock()

		proven := owner != nil && validatedCommandGroupRoute(id, &ownerSnapshot) != nil
		pending := matched && owner == nil && id.validate != nil && id.validate()
		recordState := sudoPeerUnknown
		if record.witness.state != nil {
			recordState = record.witness.state()
		}
		am.mu.Lock()
		current, stillMatched := am.groupRouteLocked(id.group)
		installed := am.checkedSudo[pid]
		if current != owner || stillMatched != matched ||
			owner != nil && (owner.PID != ownerSnapshot.PID || owner.processStart != ownerSnapshot.processStart || owner.groupPath != ownerSnapshot.groupPath) ||
			!installed.sameGeneration(record) {
			continue
		}
		samePeer := id.start != 0 && id.start == record.start || id.start == 0 && recordState == sudoPeerLive
		if recordState == sudoPeerGone || !samePeer {
			record = checkedSudoRecord{}
		}
		if !proven {
			owner = nil
		}
		return owner, proven || pending, record
	}
}

type sudoPeerState uint8

const (
	sudoPeerUnknown sudoPeerState = iota
	sudoPeerGone
	sudoPeerLive
)

type sudoPeerWitness struct {
	state   func() sudoPeerState
	release func()
}

type sudoPeerBinding struct {
	state  func() sudoPeerState
	retain func() (sudoPeerWitness, bool)
}

type sudoIdentity struct {
	legacy          bool
	releaseFallback bool
	process         sudoProcessView
	pid             int
	start           uint64
	sid             int
	sidOK           bool
	parent          int
	ancestors       []int
	group           string
	processUID      string
	invalid         bool
	peerState       func() sudoPeerState
	retainPeer      func() (sudoPeerWitness, bool)
	validate        func() bool
	validateGroup   func(string) bool
	generations     map[int]uint64
}

// packageSudoDenial runs outside the session lock, only for a local request
// that would otherwise continue. Never use the username supplied by PAM.
func (id sudoIdentity) packageSudoDenial() string {
	if id.processUID == "0" {
		return ""
	}
	if id.invalid || id.releaseFallback || id.processUID == "" || id.validate == nil || id.process.onlyAlpaconGrant == nil || !id.validate() {
		log.Info().Msg("Keeping local sudo policy for an unconfirmed peer")
		return ""
	}
	only, reason := id.process.onlyAlpaconGrant(id.pid, id.processUID)
	if only && !id.validate() {
		only, reason = false, "peer changed during policy read"
	}
	level := zerolog.InfoLevel
	if reason == exposure.SudoNonMember {
		level = zerolog.DebugLevel
	}
	log.WithLevel(level).Str("uid", id.processUID).Str("reason", reason).Bool("denied", only).Msg("Local sudo policy")
	if !only {
		return ""
	}
	if reason == exposure.SudoSSSDUnconfigured {
		return sssdSudoDenial
	}
	return "sudo for this account works only in Alpacon; use Websh or an Alpacon command"
}

func sudoIdentityFor(pid, parent int, binding sudoPeerBinding) sudoIdentity {
	peerState := binding.state
	if runtime.GOOS != "linux" && peerState != nil {
		sid, ok := sessionID(pid)
		return sudoIdentity{legacy: true, sid: sid, sidOK: ok, parent: parent}
	}
	if peerState == nil {
		sid, ok := sessionID(pid)
		start, _ := sudoProcessStart(pid)
		return sudoIdentity{
			start: start,
			sid:   sid, sidOK: ok, parent: parent, ancestors: ancestorPIDs(pid, parentPID),
		}
	}
	return observeSudoIdentity(pid, parent, binding, sudoProcessView{
		unified:          sudoUnifiedHierarchy(),
		start:            sudoProcessStart,
		sid:              sessionID,
		parent:           parentPID,
		group:            commandgroup.SessionPath,
		ownerPath:        commandgroup.Owner,
		uid:              sudoProcessUID,
		onlyAlpaconGrant: onlyAlpaconSudoGrant,
	})
}

type sudoProcessView struct {
	unified          bool
	start            func(int) (uint64, bool)
	sid              func(int) (int, bool)
	parent           func(int) (int, bool)
	group            func(int) string
	ownerPath        func(string) string
	uid              func(int) string
	onlyAlpaconGrant func(int, string) (bool, string)
}

func observeSudoIdentity(pid, parent int, binding sudoPeerBinding, process sudoProcessView) sudoIdentity {
	peerState := binding.state
	switch peerState() {
	case sudoPeerGone:
		id := releaseSudoIdentity(pid, parent, peerState, process)
		id.invalid = true
		return id
	case sudoPeerUnknown:
		return releaseSudoIdentity(pid, parent, peerState, process)
	}
	start, absent := process.start(pid)
	if absent {
		return releaseSudoIdentity(pid, parent, peerState, process)
	}
	sid, ok := process.sid(pid)
	group := process.group(pid)
	id := sudoIdentity{
		pid:     pid,
		process: process,
		start:   start,
		parent:  parent,
		sid:     sid, sidOK: ok,
		group:       group,
		processUID:  process.uid(pid),
		peerState:   peerState,
		retainPeer:  binding.retain,
		generations: make(map[int]uint64),
	}
	if ok {
		sidStart, _ := process.start(sid)
		if sidStart <= start {
			id.generations[sid] = sidStart
		}
	}
	current := pid
	currentStart := start
	for range maxSessionAncestorDepth {
		next, ok := process.parent(current)
		if !ok || next <= 1 || next == current || currentStart == 0 {
			break
		}
		nextStart, _ := process.start(next)
		parentAgain, parentOK := process.parent(current)
		generationAgain, _ := process.start(current)
		if !parentOK || parentAgain != next || generationAgain != currentStart || nextStart == 0 || nextStart > currentStart {
			break
		}
		id.ancestors = append(id.ancestors, next)
		id.generations[next] = nextStart
		current, currentStart = next, nextStart
	}
	id.validate = func() bool {
		current, _ := process.start(pid)
		return start != 0 && current == start && peerState() == sudoPeerLive
	}
	id.validateGroup = func(path string) bool {
		return inSudoCommandGroup(process.group(pid), path) && id.validate()
	}
	switch peerState() {
	case sudoPeerGone:
		id.invalid = true
		return id
	case sudoPeerUnknown:
		id.releaseFallback = true
	}
	return id
}

// releaseSudoIdentity carries only the lookup inputs used when peer evidence
// is unavailable, leaving any previously recorded ownership in force.
func releaseSudoIdentity(pid, parent int, peerState func() sudoPeerState, process sudoProcessView) sudoIdentity {
	sid, ok := process.sid(pid)
	return sudoIdentity{releaseFallback: true, pid: pid, sid: sid, sidOK: ok, parent: parent, peerState: peerState}
}

type pendingCommandStart struct {
	group string
}

func (am *AuthManager) beginCommandStart(group string) func() {
	if group == "" {
		return func() {}
	}
	start := &pendingCommandStart{group: group}
	am.mu.Lock()
	if am.pendingStarts == nil {
		am.pendingStarts = make(map[*pendingCommandStart]struct{})
	}
	am.pendingStarts[start] = struct{}{}
	am.mu.Unlock()
	return func() {
		am.mu.Lock()
		delete(am.pendingStarts, start)
		if am.startChanged != nil {
			close(am.startChanged)
			am.startChanged = nil
		}
		am.mu.Unlock()
	}
}

func (am *AuthManager) sudoRequestContext() context.Context {
	if am.ctx != nil {
		return am.ctx
	}
	return context.Background()
}

// commandRegistrationTimeout bounds a PAM request's wait for PID publication.
const commandRegistrationTimeout = 2 * time.Second

// lockSudoSession returns with mu held so the caller can act on the same
// registration. Only matching group evidence can justify waiting.
func (am *AuthManager) lockSudoSession(ctx context.Context, id sudoIdentity) (*SessionInfo, bool) {
	am.mu.Lock()
	pending := func() bool {
		return am.commandStartPendingLocked(id.group)
	}
	if !pending() {
		return am.sudoSessionLocked(id)
	}
	ctx, cancel := context.WithTimeout(ctx, commandRegistrationTimeout)
	defer cancel()
	for {
		if ctx.Err() != nil {
			return nil, id.processUID != "0"
		}
		route, _ := am.groupRouteLocked(id.group)
		if route = validatedCommandGroupRoute(id, route); route != nil {
			if ctx.Err() == nil {
				return route, true
			}
			return nil, id.processUID != "0"
		}
		if !pending() {
			return nil, id.processUID != "0"
		}
		if am.startChanged == nil {
			am.startChanged = make(chan struct{})
		}
		changed := am.startChanged
		am.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
		am.mu.Lock()
	}
}

func (am *AuthManager) commandStartPendingLocked(group string) bool {
	for start := range am.pendingStarts {
		if inSudoCommandGroup(group, start.group) {
			return true
		}
	}
	return false
}

func inSudoCommandGroup(group, commandGroup string) bool {
	return commandGroup != "" && (group == commandGroup || strings.HasPrefix(group, commandGroup+"/"))
}

func (am *AuthManager) commandGroupRouteLocked(group string) (*SessionInfo, bool) {
	for path, owner := range am.commandOwners {
		if inSudoCommandGroup(group, path) {
			if owner.PID != 0 && am.pidToSessionMap[owner.PID] == owner {
				return owner, true
			}
			return nil, true
		}
	}
	return nil, false
}

// groupRouteLocked also accepts explicitly registered command routes.
func (am *AuthManager) groupRouteLocked(group string) (*SessionInfo, bool) {
	if route, owned := am.commandGroupRouteLocked(group); owned {
		return route, true
	}
	for _, route := range am.pidToSessionMap {
		if inSudoCommandGroup(group, route.groupPath) {
			return route, true
		}
	}
	return nil, false
}

func validatedCommandGroupRoute(id sudoIdentity, route *SessionInfo) *SessionInfo {
	if route == nil || id.invalid {
		return nil
	}
	if id.generations != nil {
		current, _ := id.process.start(route.PID)
		if current != 0 && route.processStart != 0 && current != route.processStart {
			return nil
		}
	}
	if id.validateGroup != nil && !id.validateGroup(route.groupPath) {
		return nil
	}
	return route
}

func (am *AuthManager) sudoSessionLocked(id sudoIdentity) (*SessionInfo, bool) {
	if id.invalid {
		return nil, false
	}
	if id.releaseFallback {
		_, owned := am.groupRouteLocked(id.group)
		return nil, owned && id.processUID != "0"
	}
	if id.validate != nil && !id.validate() {
		_, owned := am.commandGroupRouteLocked(id.group)
		return nil, owned && id.processUID != "0"
	}
	if route, owned := am.groupRouteLocked(id.group); owned {
		route = validatedCommandGroupRoute(id, route)
		return route, route != nil || id.processUID != "0"
	}
	if id.generations == nil {
		if s, ok := am.lookupSessionLocked(id.sid, id.sidOK, id.parent); ok {
			return s, true
		}
		s, _ := am.lookupSessionAncestorLocked(id.ancestors)
		if s != nil && s.groupPath == "" {
			return nil, false
		}
		return s, s != nil
	}
	if id.sidOK {
		sid, ok := id.process.sid(id.pid)
		if !ok || sid == id.sid {
			if s := am.validSudoCandidateLocked(id, id.sid, true); s != nil {
				return s, true
			}
		}
	}
	child := id.pid
	childStart := id.start
	for _, pid := range id.ancestors {
		parent, ok := id.process.parent(child)
		currentStart, _ := id.process.start(child)
		if !ok || parent != pid || currentStart != childStart {
			break
		}
		if child == id.pid && pid == id.parent {
			if s := am.validSudoCandidateLocked(id, pid, true); s != nil {
				return s, true
			}
		} else if id.process.unified {
			s := am.pidToSessionMap[pid]
			if s != nil && s.groupPath != "" && s.effectiveKind() == TrackerKindWebsh &&
				inSudoCommandGroup(id.group, s.groupPath) && am.validSudoCandidateLocked(id, pid, true) != nil {
				return nil, id.processUID != "0"
			}
		}
		child, childStart = pid, id.generations[pid]
	}
	if len(id.ancestors) == 0 && id.parent > 1 && id.parent != id.pid {
		parent, ok := id.process.parent(id.pid)
		if !ok || parent == id.parent {
			if s := am.validSudoCandidateLocked(id, id.parent, true); s != nil {
				return s, true
			}
		}
	}
	return nil, false
}

func (am *AuthManager) validSudoCandidateLocked(id sudoIdentity, pid int, allowMissingGeneration bool) *SessionInfo {
	route := am.pidToSessionMap[pid]
	if route == nil || route.groupPath != "" && !allowMissingGeneration {
		return nil
	}
	observed := id.generations[pid]
	current, absent := id.process.start(pid)
	if absent || observed > id.start || current > id.start || observed != 0 && current != 0 && observed != current {
		return nil
	}
	if route.processStart != 0 && (observed != 0 && observed != route.processStart || current != 0 && current != route.processStart) {
		return nil
	}
	if (allowMissingGeneration || route.processStart == 0 || current != 0 && observed != 0) && id.validate() {
		return route
	}
	return nil
}

// PrepareCommandSession serializes PAM classification with command startup until
// the executor publishes the child PID or returns a startup error.
func PrepareCommandSession(ctx context.Context, commandID, username string) (context.Context, func(int), func()) {
	if commandID == "" {
		return ctx, nil, func() {}
	}
	am := authManager
	if am == nil {
		return ctx, func(int) {}, func() {}
	}
	register := func(int) {}
	finish := func() {}
	ctx = commandgroup.WithPreparation(ctx, func(ctx context.Context) context.Context {
		ctx, register, finish = am.prepareAdmittedCommandSession(ctx, commandID, username)
		return ctx
	})
	ctx = commandgroup.WithReleasePublication(ctx, func(pid int) { register(pid) })
	return ctx, func(int) {}, func() { finish() }
}

func (am *AuthManager) prepareAdmittedCommandSession(ctx context.Context, commandID, username string) (context.Context, func(int), func()) {
	ctx, group, closeGroup := commandgroup.Prepare(ctx)
	if group == "" {
		var owner *SessionInfo
		return ctx, func(child int) {
				owner = am.addPIDCommandMapping(child, commandID, username, "")
			}, func() {
				if owner != nil {
					am.removeSudoOwner(owner.PID, owner)
				}
				closeGroup()
			}
	}

	owner := &SessionInfo{
		groupPath:   group,
		workSession: workSessionFromContext(ctx),
		Kind:        TrackerKindCommand,
		CommandID:   commandID,
		Username:    username,
		StartedAt:   time.Now(),
		Requests:    make(map[string]*SudoRequest),
	}
	am.mu.Lock()
	if am.commandOwners == nil {
		am.commandOwners = make(map[string]*SessionInfo)
	}
	am.commandOwners[group] = owner
	am.mu.Unlock()
	finishStart := sync.OnceFunc(am.beginCommandStart(group))
	ctx = commandgroup.WithGroupFallback(ctx, func() {
		am.mu.Lock()
		delete(am.commandOwners, group)
		owner.groupPath = ""
		am.mu.Unlock()
		finishStart()
	})
	register := func(pid int) { am.registerCommandOwner(pid, owner, finishStart) }
	finish := func() {
		am.mu.Lock()
		delete(am.commandOwners, group)
		var pending []*SudoRequest
		if am.pidToSessionMap[owner.PID] == owner {
			delete(am.pidToSessionMap, owner.PID)
			pending = am.takePendingRequestsLocked(owner)
		}
		am.mu.Unlock()
		finishStart()
		am.denyPendingRequests(pending, "Session ended")
		closeGroup()
	}
	return ctx, register, finish
}

func (am *AuthManager) registerCommandOwner(pid int, owner *SessionInfo, finishStart func()) {
	am.mu.Lock()
	replaced := am.putSessionLocked(pid, owner)
	am.mu.Unlock()
	finishStart()
	am.recordLeaderStart(pid, owner)
	am.denyPendingRequests(replaced, "Session replaced")
	am.enrichSudoOwner(pid, owner, sudoProcessStart)
}

func (am *AuthManager) registerStartedCommand(pid int, commandID, username, group string) {
	if group != "" && !inSudoCommandGroup(commandgroup.Path(pid), group) {
		group = ""
	}
	am.addPIDCommandMapping(pid, commandID, username, group)
}

// AddPIDSessionMapping registers an entry for a Websh PTY session. Unset Kind,
// Requests, StartedAt and PID are filled in; CommandID is always cleared to keep
// the websh and command fields mutually exclusive per entry.
func (am *AuthManager) AddPIDSessionMapping(pid int, session *SessionInfo) {
	if session == nil {
		return
	}

	am.mu.Lock()
	// Filled in under the lock: re-registering the entry already installed for
	// this pid writes fields a concurrent lookup is reading.
	if session.Kind == "" {
		session.Kind = TrackerKindWebsh
	}
	if session.Requests == nil {
		session.Requests = make(map[string]*SudoRequest)
	}
	session.CommandID = ""
	if session.StartedAt.IsZero() {
		session.StartedAt = time.Now()
	}
	replaced := am.putSessionLocked(pid, session)
	log.Debug().
		Int("pid", pid).
		Str("kind", session.effectiveKind()).
		Str("session_id", session.SessionID).
		Msg("PID mapping added")
	am.mu.Unlock()

	am.recordLeaderStart(pid, session)
	am.denyPendingRequests(replaced, "Session replaced")
	am.enrichSudoOwner(pid, session, sudoProcessStart)
}

// recordLeaderStart runs after the entry is published, so a sudo request does not miss the entry
// while the start time is read. Until then the start time counts as unknown.
func (am *AuthManager) recordLeaderStart(pid int, session *SessionInfo) {
	start, _ := sudoProcessStart(pid)
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.pidToSessionMap[pid] == session {
		session.leaderStart = start
	}
}

func (am *AuthManager) enrichSudoOwner(pid int, owner *SessionInfo, read func(int) (uint64, bool)) {
	am.mu.RLock()
	placed := am.pidToSessionMap[pid] == owner && owner.groupPath != "" && owner.processStart == 0
	am.mu.RUnlock()
	if !placed {
		return
	}
	start, _ := read(pid)
	am.mu.Lock()
	if am.pidToSessionMap[pid] == owner && owner.processStart == 0 {
		owner.processStart = start
	}
	am.mu.Unlock()
}

// putSessionLocked installs the entry for pid and hands the pending requests of
// the entry it displaces to the caller, who owns answering them—otherwise they
// wait out the PAM client's own timeout. Callers must hold am.mu.
func (am *AuthManager) putSessionLocked(pid int, session *SessionInfo) []*SudoRequest {
	var replaced []*SudoRequest

	if old, exists := am.pidToSessionMap[pid]; exists && old != session {
		replaced = am.takePendingRequestsLocked(old)
	}
	if session.PID != pid {
		session.PID = pid
	}
	session.leaderStart, session.leaderReused = 0, false
	am.pidToSessionMap[pid] = session

	return replaced
}

// removeSudoOwner removes only the launch that requested cleanup.
func (am *AuthManager) removeSudoOwner(pid int, owner *SessionInfo) {
	am.mu.Lock()
	var pending []*SudoRequest
	if owner != nil && am.pidToSessionMap[pid] == owner {
		delete(am.pidToSessionMap, pid)
		pending = am.takePendingRequestsLocked(owner)
	}
	am.mu.Unlock()
	am.denyPendingRequests(pending, "Session ended")
}

func (am *AuthManager) RemovePIDSessionMapping(pid int) {
	var pending []*SudoRequest

	am.mu.Lock()
	if session, exists := am.pidToSessionMap[pid]; exists {
		delete(am.pidToSessionMap, pid)
		pending = am.takePendingRequestsLocked(session)
		log.Debug().
			Int("pid", pid).
			Str("kind", session.effectiveKind()).
			Str("session_id", session.SessionID).
			Str("command_id", session.CommandID).
			Msg("PID mapping removed")
	}
	am.mu.Unlock()

	am.denyPendingRequests(pending, "Session ended")
}

// AddPIDCommandMapping registers the root pid of a deploy shell Command
// execution so alpamon-pam can attribute a sudo call made inside the Command
// (or any descendant) to the originating Command.ID. It must be called before
// the child process can exec sudo, or sudo reaches the PAM module before the
// tracker knows about the pid. Safe to call from any goroutine.
func (am *AuthManager) AddPIDCommandMapping(pid int, commandID, username string) {
	am.addPIDCommandMapping(pid, commandID, username, "")
}

func (am *AuthManager) addPIDCommandMapping(pid int, commandID, username, group string) *SessionInfo {
	if pid <= 0 || commandID == "" {
		return nil
	}
	info := &SessionInfo{
		groupPath: group,
		Kind:      TrackerKindCommand,
		CommandID: commandID,
		Username:  username,
		PID:       pid,
		StartedAt: time.Now(),
		Requests:  make(map[string]*SudoRequest),
	}
	am.mu.Lock()
	replaced := am.putSessionLocked(pid, info)
	am.mu.Unlock()

	am.recordLeaderStart(pid, info)
	am.denyPendingRequests(replaced, "Session replaced")
	am.enrichSudoOwner(pid, info, sudoProcessStart)

	log.Debug().
		Int("pid", pid).
		Str("command_id", commandID).
		Str("username", username).
		Msg("Command PID mapping added")
	return info
}

// RemovePIDCommandMapping deletes the tracker entry for a deploy shell
// Command's root pid. It only removes the entry when it still has the
// matching command_id; callers must pass a non-empty commandID so that
// a pid reused by an unrelated entry (e.g. a legacy leftover from a
// crash) cannot be dropped accidentally.
func (am *AuthManager) RemovePIDCommandMapping(pid int, commandID string) {
	if pid <= 0 || commandID == "" {
		return
	}
	var pending []*SudoRequest

	am.mu.Lock()
	if existing, ok := am.pidToSessionMap[pid]; ok {
		if existing.effectiveKind() == TrackerKindCommand &&
			existing.CommandID == commandID {
			delete(am.pidToSessionMap, pid)
			pending = am.takePendingRequestsLocked(existing)
			log.Debug().
				Int("pid", pid).
				Str("command_id", existing.CommandID).
				Msg("Command PID mapping removed")
		}
	}
	am.mu.Unlock()

	am.denyPendingRequests(pending, "Session ended")
}

// TrackerEntry is a read-only snapshot of a tracker entry, returned by LookupPID
// so callers can inspect state without taking the AuthManager's lock.
type TrackerEntry struct {
	Kind      string
	SessionID string
	CommandID string
	Username  string
	PID       int
	StartedAt time.Time
}

// LookupPID returns a snapshot of the tracker entry for pid (if any).
// The second return value reports whether an entry was found.
func (am *AuthManager) LookupPID(pid int) (TrackerEntry, bool) {
	am.mu.RLock()
	defer am.mu.RUnlock()
	info, ok := am.pidToSessionMap[pid]
	if !ok {
		return TrackerEntry{}, false
	}
	return TrackerEntry{
		Kind:      info.effectiveKind(),
		SessionID: info.SessionID,
		CommandID: info.CommandID,
		Username:  info.Username,
		PID:       info.PID,
		StartedAt: info.StartedAt,
	}, true
}

// signalCompletion releases the waiter of exactly this instance. It never
// blocks: the buffer holds one signal, and the waiter only needs one. A request
// built without a channel (tests) is a no-op.
func (am *AuthManager) signalCompletion(req *SudoRequest) {
	req.completionOnce.Do(func() {
		select {
		case req.done <- struct{}{}:
		default:
		}
	})
}

func (req *SudoRequest) closeConnection() {
	req.closeOnce.Do(func() {
		if req.Connection != nil {
			_ = req.Connection.Close()
		}
	})
}

func (am *AuthManager) Stop() {
	am.StopAndReportTimeout()
}

// StopAndReportTimeout reports whether the outbox outlived its bounded stop.
func (am *AuthManager) StopAndReportTimeout() bool {
	am.socketMu.Lock()
	listener, acceptDone := am.listener, am.acceptDone
	am.socketsStopped = true
	am.socketMu.Unlock()
	removeSocket := func() {}
	if listener != nil {
		removeSocket, _ = utils.CloseUnixListenerForDrain(listener)
	}
	readGrace, stopReadGrace := context.WithTimeout(context.Background(), authShutdownReadGrace)
	defer stopReadGrace()
	am.mu.Lock()
	am.sudoStopped = true
	records := am.checkedSudo
	am.checkedSudo = nil
	var pending, posting, held []*SudoRequest
	for _, session := range am.pidToSessionMap {
		for _, req := range am.takePendingRequestsLocked(session) {
			switch {
			case req.hold != nil:
				held = append(held, req)
			case req.posting:
				posting = append(posting, req)
			default:
				pending = append(pending, req)
			}
		}
	}
	am.mu.Unlock()
	if am.cancel != nil {
		am.cancel()
	}
	var shutdown sync.WaitGroup
	for _, batch := range []struct {
		requests     []*SudoRequest
		reason, code string
	}{
		{pending, "Service shutdown", ""},
		{posting, "Communication error", ""},
		{held, "Service shutdown", sudoCodeApprovalPending},
	} {
		shutdown.Go(func() {
			defer safego.Recover("shutdown sudo requests", nil)
			am.denyPendingRequestsWithCode(batch.requests, batch.reason, batch.code)
			for _, req := range batch.requests {
				if req.writer != nil {
					<-req.writer.finished
				}
			}
		})
	}

	for _, req := range held {
		shutdown.Go(func() {
			defer safego.Recover("sudo wait-ended report on shutdown", nil)
			am.postWaitEndedOnce(context.Background(), req.Request, req.hold)
		})
	}

	for _, record := range records {
		if record.witness.release != nil {
			record.witness.release()
		}
	}
	if acceptDone != nil {
		<-acceptDone
	}
	am.socketMu.Lock()
	accepted := slices.Collect(maps.Values(am.sockets))
	am.socketMu.Unlock()
	for _, socket := range accepted {
		socket.awaitReply(readGrace)
	}
	shutdown.Wait()
	removeSocket()

	// Events already acked finish reaching the disk; held ones stay there for
	// the next run. Only a manager that was started has a drain to join.
	if am.outbox != nil && am.cancel != nil {
		if !am.outbox.stop(accessOutboxStopTimeout) {
			log.Warn().Msg("Access event outbox did not stop in time")
			return true
		}
	}
	return false
}

// finalizeRequest is the single owner of the final response for a registered
// request: the PAM client parses everything it reads as one JSON document, so a
// second response breaks it. Whoever removes the request from the map under
// am.mu finalizes it, and nobody else may write to its connection. It always
// denies—approvals arrive from the server and are answered by
// HandleSudoApprovalResponse. It records the ending before releasing am.mu.
//
// It reports whether it took the request. A false means someone else did, and
// that taker's response may still be going out, so a caller holding the
// connection owes it an awaitTakenRequest before its own close.
func (am *AuthManager) finalizeRequest(req *SudoRequest, reason string) bool {
	am.mu.Lock()
	taken := am.takeInstanceLocked(req)
	if taken {
		am.rememberEndedLocked(req)
	}
	am.mu.Unlock()

	if !taken {
		// Routine: the server response or a session teardown took the request first.
		log.Debug().
			Str("request_id", req.Request.RequestID).
			Str("reason", reason).
			Msg("No pending sudo request to finalize")
		return false
	}

	am.denyPendingRequests([]*SudoRequest{req}, reason)

	return true
}

// takeInstanceLocked deregisters req itself and reports whether it was still
// registered; takePendingRequestsLocked does the same for a whole session.
// Deregistering nowhere else is what keeps a request from being answered twice.
// It compares the instance, not the id: a newer request that reuses the id (the
// sudo pid) is never taken in the old one's place. Callers must hold am.mu.
func (am *AuthManager) takeInstanceLocked(req *SudoRequest) bool {
	for _, session := range am.pidToSessionMap {
		if session.Requests[req.Request.RequestID] == req {
			delete(session.Requests, req.Request.RequestID)
			req.selectFinalWrite()
			return true
		}
	}

	return false
}

// displaceRequestLocked takes the request registered under requestID, if any,
// so a newer request with the same id can register. A held one has its id
// guarded against the old wait's late verdict in the same critical section.
// The caller owns releaseDisplaced on the result. Callers must hold am.mu.
func (am *AuthManager) displaceRequestLocked(requestID string) *SudoRequest {
	old := am.findRequestLocked(requestID)
	if old == nil {
		return nil
	}
	am.takeInstanceLocked(old)
	old.displaced = true
	am.rememberEndedLocked(old)
	old.queueFinalWrite(sudoFinalWrite{closeOnly: true})
	return old
}

// releaseDisplaced closes a displaced request without writing to it (its sudo
// process is gone) and releases its waiter. A held one's end is reported to the
// server before it returns, so the caller can post newcomer's request after it,
// unless newcomer is the same wait, which the server continues. Must run
// without am.mu held.
func (am *AuthManager) releaseDisplaced(old, newcomer *SudoRequest) {
	if old == nil {
		return
	}
	log.Warn().Str("request_id", old.Request.RequestID).
		Msg("A new sudo request reuses the id of a pending one; dropping the old one")
	if old.writer == nil {
		old.writeMu.Lock()
		old.final = true
		if old.Connection != nil {
			_ = old.Connection.Close()
		}
		old.writeMu.Unlock()
		am.signalCompletion(old)
	}
	if old.hold != nil && !sameWait(old, newcomer) {
		am.postWaitEndedOnce(am.ctx, old.Request, old.hold)
	}
}

// Older PAM clients send only command text. Current clients also omit the
// list if it would put the request over 8192 bytes. On PID reuse, a missing
// list matches only another missing list.
func sameWait(a, b *SudoRequest) bool {
	return a.argsHash == b.argsHash && sameWaitCommand(a.Request, b.Request)
}

func sameWaitCommand(a, b SudoApprovalRequest) bool {
	return a.SessionID == b.SessionID && a.CommandID == b.CommandID &&
		a.Command == b.Command && a.RunasUser == b.RunasUser
}

// takePendingRequestsLocked detaches a session's pending requests. They are then
// beyond finalizeRequest's reach, so the taker owns answering them, which
// denyPendingRequests does. Each request has its id guarded against a late
// verdict in the same critical section. Callers must hold am.mu.
func (am *AuthManager) takePendingRequestsLocked(session *SessionInfo) []*SudoRequest {
	pending := slices.Collect(maps.Values(session.Requests))
	clear(session.Requests)
	for _, req := range pending {
		req.selectFinalWrite()
		am.rememberEndedLocked(req)
	}
	return pending
}

// denyPendingRequests answers each detached request, closes its connection, and
// releases the goroutine waiting on it—which would otherwise hold an answered
// request until its own 30s timeout. One goroutine per request is what keeps
// authSocketHandoverTimeout honest: answered in sequence, request k's signal would
// sit behind every write before it, so one peer that stopped reading pushes the
// later waiters past their bound and they close connections this loop has yet to
// write to. Must run without am.mu held: it writes to client sockets.
//
// A held request among them also has its wait reported as ended: the session
// is gone, and the server's wait would otherwise run to its own deadline.
func (am *AuthManager) denyPendingRequests(pending []*SudoRequest, reason string) {
	am.denyPendingRequestsWithCode(pending, reason, "")
	for _, req := range pending {
		// hold is stable once the request is taken: beginHold sets it only
		// on a registered request.
		if req.hold != nil {
			go am.postWaitEnded(req.Request, req.hold)
		}
	}
}

// denyPendingRequestsWithCode is denyPendingRequests with a machine-readable
// code on every deny.
func (am *AuthManager) denyPendingRequestsWithCode(pending []*SudoRequest, reason, errorCode string) {
	var wg sync.WaitGroup
	for _, req := range pending {
		if req.queueFinalWrite(sudoFinalWrite{response: sudoApprovalResponse(req.Request, false, reason, errorCode)}) {
			continue
		}
		wg.Go(func() {
			// handleSudoRequest's recover used to cover this work, back when
			// finalizeRequest ran it on the waiter's own stack. Off that stack, an
			// unrecovered panic takes the whole agent down instead of one request.
			defer safego.Recover("sudo request denial", func() {
				log.Error().Str("request_id", req.Request.RequestID).Msg("Sudo request denial panicked")
			})
			// Registered last so it runs first on the way out: after the write and the
			// close on the ordinary path, and during unwinding on the panic path, where
			// the write has already failed and the waiter would otherwise park out the
			// whole handover bound for a body that is never coming.
			defer am.signalCompletion(req)
			if req.Connection != nil {
				// writeMu is released by its own defer: on the panic path the
				// signal above must not find it still held.
				req.writeMu.Lock()
				defer req.writeMu.Unlock()
				req.final = true
				am.sendSudoApprovalResponse(req.Connection, req.Request, false, reason, errorCode)
				_ = req.Connection.Close()
			}
		})
	}
	wg.Wait()
}

// verdictMismatchLocked applies attempt matching before the legacy fallback.
// Callers must hold am.mu.
func (am *AuthManager) verdictMismatchLocked(response SudoApprovalResponse, req *SudoRequest) string {
	if response.ApprovalNonce != "" {
		if subtle.ConstantTimeCompare([]byte(response.ApprovalNonce), []byte(req.Request.ApprovalNonce)) != 1 {
			return "approval nonce"
		}
		return ""
	}
	if req.nonceBound {
		return "missing approval nonce"
	}
	return am.mismatchLocked(response, req)
}

// findVerdictRequestLocked finds the attempt named by a verdict. Callers hold am.mu.
func (am *AuthManager) findVerdictRequestLocked(response SudoApprovalResponse) *SudoRequest {
	if response.ApprovalNonce == "" {
		return am.findRequestLocked(response.RequestID)
	}
	for _, session := range am.pidToSessionMap {
		for _, req := range session.Requests {
			if subtle.ConstantTimeCompare([]byte(response.ApprovalNonce), []byte(req.Request.ApprovalNonce)) == 1 {
				return req
			}
		}
	}
	return nil
}

func sudoVerdictDropLevel(reason string) zerolog.Level {
	if reason == "approval nonce" || reason == "missing approval nonce" {
		return zerolog.DebugLevel
	}
	return zerolog.WarnLevel
}
