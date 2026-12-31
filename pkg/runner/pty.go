//go:build !windows

package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/alpacax/alpamon/v2/internal/commandgroup"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/internal/retry"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/alpacax/alpamon/v2/pkg/wsclient"
	"github.com/creack/pty"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

type PtyClient struct {
	conn *websocket.Conn
	// keepalive belongs to conn and is replaced with it, under recoveryMu. Nil for a conn installConn did not install.
	keepalive          *connKeepalive
	apiSession         *scheduler.Session
	requestHeader      http.Header
	cmd                *exec.Cmd
	ptmx               *os.File
	url                string
	rows               uint16
	cols               uint16
	username           string
	groupname          string
	homeDirectory      string
	shell              string
	sessionID          string
	wsToPty            chan terminalFrame
	ptyToWs            chan []byte
	isRecovering       atomic.Bool // default : false
	recoveryMu         sync.Mutex
	recoveryDone       chan struct{} // closed on each completed recovery, then replaced
	manager            *TerminalManager
	commandID          string
	cancelState        *commandcancel.State
	cancelDone         <-chan struct{}
	finishCancellation func() (bool, []int)
	closeOnce          sync.Once
	// openedBy is the grant of the connection that delivered openpty, nil when
	// unprotected. The first connection and the shell belong to it.
	openedBy *agentlease.Grant
	// workSession fences this terminal's input while its Work Session is
	// paused; nil for a session-less terminal.
	workSession        *workSessionBinding
	releaseWorkSession func()
	closeSudoGroup     func()
	sudoOwner          *SessionInfo
	sudoRegistrationMu sync.Mutex
	// input carries governed input to the terminal one bounded write at a
	// time.
	input terminalInput
}

const (
	// maxRecoveryTimeout bounds how long a single recovery attempt is allowed to keep
	// retrying before the session gives up and ends the shell. Short network
	// interruptions and upstream restarts commonly last longer than a minute, so the
	// budget is generous enough to outlive them.
	maxRecoveryTimeout       = 5 * time.Minute
	reconnectPtyWebsocketURL = "/api/websh/pty-channels/"
	bufferSize               = 8192
	channelCapacity          = 64

	sessionCloseCode = 4000
)

func NewPtyClient(data protocol.CommandData, apiSession *scheduler.Session, manager *TerminalManager) *PtyClient {
	headers := http.Header{
		"Authorization": {fmt.Sprintf(`id="%s", key="%s"`, config.GlobalSettings.ID, config.GlobalSettings.Key)},
		"Origin":        {config.GlobalSettings.ServerURL},
	}

	return &PtyClient{
		apiSession:    apiSession,
		requestHeader: headers,
		url:           data.URL,
		rows:          data.Rows,
		cols:          data.Cols,
		username:      data.Username,
		groupname:     data.Groupname,
		homeDirectory: data.HomeDirectory,
		shell:         data.Shell,
		sessionID:     data.SessionID,
		wsToPty:       make(chan terminalFrame, channelCapacity),
		ptyToWs:       make(chan []byte, channelCapacity),
		recoveryDone:  make(chan struct{}),
		manager:       manager,
	}
}

// prepareTerminalGroup is a variable so that a test can act while it runs.
var prepareTerminalGroup = commandgroup.Prepare

// initializePtySession dials the Websh channel and starts the shell. ctx is the
// session context: it bounds the channel's keepalive pings.
func (pc *PtyClient) initializePtySession(ctx context.Context) error {
	sanitizedURL, err := validateWebSocketURL(pc.url)
	if err != nil {
		return err
	}
	pc.url = sanitizedURL
	dialer := websocket.Dialer{
		Proxy:            utils.WebsocketProxy,
		HandshakeTimeout: handshakeTimeout,
		TLSClientConfig:  websocketTLSConfig(),
	}
	grant, err := ChildGrant(agentlease.WithGrant(ctx, pc.openedBy))
	if err != nil {
		return fmt.Errorf("failed to connect Websh server: %w", err)
	}
	bounded, finish := wsclient.Abortable(ctx, &dialer)
	conn, _, err := bounded.DialContext(ctx, sanitizedURL, grant.Apply(pc.requestHeader))
	finish()
	if err != nil {
		return fmt.Errorf("failed to connect Websh server: %w", err)
	}
	closeWithGrant(ctx, grant, conn)
	pc.installConn(ctx, conn)

	shell, args := resolveShell(pc.shell, loadValidShells())
	pc.cmd = exec.Command(shell, args...)
	// login(1) convention: a leading "-" in argv[0] makes any shell a login
	// shell, so profile files are sourced without shell-specific -l flags.
	pc.cmd.Args[0] = "-" + filepath.Base(shell)
	uid, gid, groupIds, env, err := pc.getPtyUserAndEnv()
	if err != nil {
		return fmt.Errorf("failed to get user/env: %w", err)
	}
	env["SHELL"] = shell
	if err = pc.setPtyCmdSysProcAttrAndEnv(uid, gid, groupIds, env); err != nil {
		return fmt.Errorf("failed to set process credentials: %w", err)
	}

	initialSize := &pty.Winsize{Rows: pc.rows, Cols: pc.cols}
	releaseStart, err := pc.workSession.beginProcessStart()
	if err != nil {
		return fmt.Errorf("work session refused terminal start: %w", err)
	}
	defer releaseStart()
	if err := ctx.Err(); err != nil {
		return err
	}
	group := ""
	finishStart := func() {}
	if pc.manager.auth != nil {
		var closeGroup func()
		ctx, group, closeGroup = prepareTerminalGroup(ctx)
		pc.closeSudoGroup = closeGroup
		defer func() {
			if pc.cmd == nil || pc.cmd.Process == nil {
				closeGroup()
				pc.closeSudoGroup = nil
			}
		}()
		finishStart = sync.OnceFunc(pc.manager.auth.beginCommandStart(group))
		defer finishStart()
		ctx = commandgroup.WithGroupFallback(ctx, func() {
			group = ""
			finishStart()
		})
		commandgroup.Configure(ctx, pc.cmd)
	}
	pc.cmd, err = commandgroup.StartCommand(ctx, pc.cmd, func(cmd *exec.Cmd) error {
		// Checked at each attempt, because preparing one may take time.
		if !grant.Live() {
			return errGrantEnded
		}
		var err error
		pc.ptmx, err = startTerminal(cmd, initialSize)
		return err
	})
	if err != nil {
		return fmt.Errorf("failed to start pty: %w", err)
	}

	pid := pc.cmd.Process.Pid
	// Hold the leader before exposing the terminal to concurrent teardown.
	commandcancel.HoldLeader(pid)

	// Add PID-to-session mapping for auth manager.
	sessionInfo := &SessionInfo{
		groupPath:   group,
		workSession: pc.workSession,
		Kind:        TrackerKindWebsh,
		SessionID:   pc.sessionID,
		Username:    pc.username,
		PID:         pid,
		PtyClient:   pc,
		Requests:    make(map[string]*SudoRequest),
	}

	// The shell leads its own session, so every job-control group it starts
	// stays owned by the terminal's Work Session.
	pc.sudoRegistrationMu.Lock()
	pc.sudoOwner = sessionInfo
	pc.manager.Register(pc.sessionID, pc)
	pc.manager.trackPID(pid, sessionInfo)
	pc.sudoRegistrationMu.Unlock()
	finishStart()
	pc.workSession.trackTerminalProcess(pc.commandID, pid)

	return nil
}

// TrackCommand retains the openpty command ID until the terminal closes.
// Call before starting the background worker, while the command is registered.
func (pc *PtyClient) TrackCommand(ctx context.Context, id string) {
	pc.commandID = id
	pc.openedBy = agentlease.FromContext(ctx)
	pc.workSession = workSessionFromContext(ctx)
	pc.releaseWorkSession = pc.workSession.registerTerminal(pc.sessionID, id)
	registry, _ := ctx.Value(cancellationRegistryKey{}).(*commandCancellations)
	if registry == nil || id == "" || len(id) > maxCommandID {
		return
	}
	terminalCtx, state := registry.register(context.Background(), id)
	pc.cancelState, pc.cancelDone = state, terminalCtx.Done()
	pc.finishCancellation = func() (bool, []int) { return registry.finish(id, state) }
}

func (pc *PtyClient) RunPtyBackground() {
	log.Debug().Msg("Starting Websh session in background.")
	defer safego.Recover("Websh session", nil)
	defer pc.close()

	// Deferred after close, so it runs first: the keepalive pings stop before close tears the channel down.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-pc.cancelDone:
			cancel()
		case <-ctx.Done():
		}
	}()
	if pc.cancelState != nil {
		select {
		case <-pc.cancelDone:
			pc.cancelState.Observe()
			return
		default:
		}
	}

	err := pc.initializePtySession(ctx)
	if err != nil {
		if ctx.Err() != nil { // an aborted upgrade fails with a socket timeout, not context.Canceled
			pc.cancelState.Observe()
		}
		log.Error().Err(err).Str("sessionID", pc.sessionID).Str("username", pc.username).Msg("Failed to initialize PTY session.")
		return
	}

	recoveryChan := make(chan struct{}, 1)
	pc.startPumps(ctx, cancel, recoveryChan)
	pc.runRecoveryLoop(ctx, cancel, recoveryChan)
}

// startPumps starts the four copy loops.
func (pc *PtyClient) startPumps(ctx context.Context, cancel context.CancelFunc, recoveryChan chan struct{}) {
	goPumps(cancel, pc.pumps(ctx, cancel, recoveryChan))
}

// pumps names the four copy loops startPumps runs.
func (pc *PtyClient) pumps(ctx context.Context, cancel context.CancelFunc, recoveryChan chan struct{}) map[string]func() {
	return map[string]func(){
		"Websh PTY reader":     func() { pc.readFromPty(ctx, cancel) },
		"Websh channel writer": func() { pc.writeToWebsocket(ctx, cancel, recoveryChan) },
		"Websh channel reader": func() { pc.readFromWebsocket(ctx, cancel, recoveryChan) },
		"Websh PTY writer":     func() { pc.writeToPty(ctx, cancel) },
	}
}

// runRecoveryLoop serializes recovery attempts; completion is broadcast by closing recoveryDone so sides that were not waiting cannot stall the next cycle.
func (pc *PtyClient) runRecoveryLoop(ctx context.Context, cancel context.CancelFunc, recoveryChan chan struct{}) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-recoveryChan:
			log.Debug().Msg("Attempting to reconnect Websh channel...")
			if err := pc.recovery(ctx); err != nil {
				pc.clearRecovering()
				cancel()
				return
			}
			pc.completeRecovery()
		}
	}
}

// clearRecovering releases single-flight without waking waiters; the caller cancels the session, so waiters exit via ctx.Done instead.
func (pc *PtyClient) clearRecovering() {
	pc.recoveryMu.Lock()
	defer pc.recoveryMu.Unlock()
	pc.isRecovering.Store(false)
}

// completeRecovery does flag-clear, close and rotate in one recoveryMu step so no waiter can observe the flag cleared against the about-to-be-replaced channel.
func (pc *PtyClient) completeRecovery() {
	pc.recoveryMu.Lock()
	defer pc.recoveryMu.Unlock()
	pc.isRecovering.Store(false)
	close(pc.recoveryDone)
	pc.recoveryDone = make(chan struct{})
}

// getConn reads pc.conn under recoveryMu because recovery replaces it while the read/write goroutines are still running.
func (pc *PtyClient) getConn() *websocket.Conn {
	pc.recoveryMu.Lock()
	defer pc.recoveryMu.Unlock()
	return pc.conn
}

// getConnState returns the current conn together with its keepalive state.
func (pc *PtyClient) getConnState() (*websocket.Conn, *connKeepalive) {
	pc.recoveryMu.Lock()
	defer pc.recoveryMu.Unlock()
	return pc.conn, pc.keepalive
}

// installConn makes conn current with the control connection's liveness: a
// ping every keepaliveInterval and a read deadline of keepaliveTimeout that
// every pong and every received frame pushes out. It stops the replaced conn's pings and returns that conn; the caller
// must close it. ctx is the session context, not a recovery attempt's: the
// pings must outlive the recovery that installed them.
func (pc *PtyClient) installConn(ctx context.Context, conn *websocket.Conn) *websocket.Conn {
	ka := newConnKeepalive()
	watchPongs(conn, ka)

	pc.recoveryMu.Lock()
	old, oldKeepalive := pc.conn, pc.keepalive
	pc.conn, pc.keepalive = conn, ka
	pc.recoveryMu.Unlock()

	oldKeepalive.stop()
	goPingConn(ctx, "Websh keepalive", conn, ka, pc.getConn)
	return old
}

// ptyReadDeadline is the deadline readFromWebsocket arms before each read.
// Unlike the control connection, it is armed from the dial on, not only after
// the first pong: a path that goes silent right after a dial, as it often does
// during recovery, must still be detected within keepaliveTimeout. Expiry only
// enters recovery, so a peer that ignores pings but sends frames stays up, and
// one that sends nothing at all is redialled rather than ending the shell.
func ptyReadDeadline() time.Time {
	return time.Now().Add(keepaliveTimeout)
}

// isTimeout reports whether err is a read that hit its deadline.
func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// waitForRecovery requests a reconnect for the conn that errored—unless recovery already replaced it—and blocks until it completes; false means the session ended.
func (pc *PtyClient) waitForRecovery(ctx context.Context, conn *websocket.Conn, recoveryChan chan struct{}) bool {
	// Snapshot the completion channel, the conn check, and the single-flight CAS under one lock so completeRecovery cannot interleave and wake this waiter on a stale channel generation.
	pc.recoveryMu.Lock()
	if pc.conn != conn {
		pc.recoveryMu.Unlock()
		return true
	}
	recovered := pc.recoveryDone
	request := pc.isRecovering.CompareAndSwap(false, true)
	pc.recoveryMu.Unlock()

	if request {
		recoveryChan <- struct{}{}
	}
	select {
	case <-recovered:
		return true
	case <-ctx.Done():
		return false
	}
}

func (pc *PtyClient) readFromWebsocket(ctx context.Context, cancel context.CancelFunc, recoveryChan chan struct{}) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
			conn := pc.getConn()
			var msg []byte
			err := conn.SetReadDeadline(ptyReadDeadline())
			if err == nil {
				_, msg, err = conn.ReadMessage()
			}
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway, sessionCloseCode) {
					log.Debug().Msg("Websh channel closed by peer.")
					cancel()
					return
				}
				// A silent channel is recovered like any other read failure; the shell keeps running.
				if isTimeout(err) {
					log.Warn().Msgf("No response on the Websh channel for %s; reconnecting.", keepaliveTimeout)
				}

				if !pc.waitForRecovery(ctx, conn, recoveryChan) {
					return
				}
				continue
			}
			if !pc.enqueueInput(ctx, msg) {
				return
			}
		}
	}
}

// writeInput writes one input message to the terminal, or drops it while
// the terminal's Work Session is fenced. Dropped input is never replayed.
func (pc *PtyClient) writeInput(msg []byte) error {
	if !pc.workSession.inputAllowed() {
		log.Debug().Str("session_id", pc.sessionID).Int("size", len(msg)).Msg("Dropped terminal input of a fenced work session.")
		return nil
	}
	_, err := pc.ptmx.Write(msg)
	return err
}

// writeTerminal writes msg to the terminal. Not every terminal supports a
// write deadline, so writeChunk bounds the wait instead.
func (pc *PtyClient) writeTerminal(msg []byte) (int, error) {
	return pc.ptmx.Write(msg)
}

func (pc *PtyClient) readFromPty(ctx context.Context, cancel context.CancelFunc) {
	buf := make([]byte, bufferSize)
	for {
		select {
		case <-ctx.Done():
			return
		default:
			n, err := pc.ptmx.Read(buf)
			if err != nil {
				cancel()
				return
			}
			select {
			case pc.ptyToWs <- append([]byte(nil), buf[:n]...):
			case <-ctx.Done():
				return
			}
		}
	}
}

func (pc *PtyClient) writeToWebsocket(ctx context.Context, cancel context.CancelFunc, recoveryChan chan struct{}) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-pc.ptyToWs:
			if !pc.writeMsgWithRecovery(ctx, cancel, recoveryChan, msg) {
				return
			}
		}
	}
}

// writeMsgWithRecovery writes msg to the current connection and, after a
// successful recovery, retries the same msg on the new connection instead of
// falling through to the next channel read—otherwise the chunk whose write
// failed is silently dropped. It keeps retrying across further recoveries
// (the new connection can fail too) until msg is written or recovery reports
// the session has ended. Returns false when the caller should stop.
//
// Retrying the same msg cannot produce a duplicate message at the peer, even
// though the underlying net.Conn.Write behind WriteMessage can fail after
// writing some or all of a frame's bytes: WriteMessage writes one complete
// WebSocket frame, and a peer's WebSocket reader only ever hands a message up
// to the terminal once it has read a complete, well-formed frame. An error
// here means that frame did not fully reach the peer as written, so at worst
// the peer's reader sees a truncated frame; that ends its Read with an error
// and tears the connection down—the same failure this loop is already
// reacting to—without ever surfacing a message. So the retry on the new
// connection is the first complete delivery of msg, not a duplicate.
func (pc *PtyClient) writeMsgWithRecovery(ctx context.Context, cancel context.CancelFunc, recoveryChan chan struct{}, msg []byte) bool {
	for {
		conn := pc.getConn()
		err := conn.WriteMessage(websocket.BinaryMessage, msg)
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway, sessionCloseCode) {
			log.Debug().Msg("Websh channel closed by peer.")
			cancel()
			return false
		}

		if !pc.waitForRecovery(ctx, conn, recoveryChan) {
			return false
		}
		// Recovery succeeded: loop back and retry msg on the new connection
		// before reading the next one off pc.ptyToWs.
	}
}

func (pc *PtyClient) resize(rows, cols uint16) error {
	err := pty.Setsize(pc.ptmx, &pty.Winsize{
		Rows: rows,
		Cols: cols,
	})
	if err != nil {
		log.Warn().Err(err).Msg("Failed to resize terminal.")
		return err
	}
	pc.rows = rows
	pc.cols = cols
	log.Debug().Msgf("Resized terminal for %s to %dx%d.", pc.sessionID, pc.rows, pc.cols)
	return nil
}

// Resize is the exported version of resize for external packages
func (pc *PtyClient) Resize(rows, cols uint16) error {
	return pc.resize(rows, cols)
}

// Refresh redraws the terminal by sending SIGWINCH to the PTY's foreground process group, so
// full-screen programs repaint too. With no foreground group (shell exited) it returns an error.
func (pc *PtyClient) Refresh() error {
	if pc.ptmx == nil {
		return fmt.Errorf("no PTY for session %s", pc.sessionID)
	}

	pgid, err := unix.IoctlGetInt(int(pc.ptmx.Fd()), unix.TIOCGPGRP)
	if err != nil {
		log.Warn().Err(err).Msg("Failed to get foreground process group, falling back to shell PID.")
		if pc.cmd == nil || pc.cmd.Process == nil {
			return fmt.Errorf("no running process for session %s", pc.sessionID)
		}
		pgid = pc.cmd.Process.Pid
	}
	// A PTY whose shell has exited reports 0, and kill(0, sig) signals Alpamon's own group.
	if pgid <= 0 {
		return fmt.Errorf("no foreground process group for session %s", pc.sessionID)
	}

	err = syscall.Kill(-pgid, syscall.SIGWINCH)
	if err != nil {
		log.Warn().Err(err).Msg("Failed to send SIGWINCH to terminal.")
		return err
	}
	log.Debug().Msgf("Sent SIGWINCH to process group %d for %s.", pgid, pc.sessionID)
	return nil
}

// close terminates the PTY session and cleans up resources.
// It ensures that the PTY, command, and WebSocket connection are properly closed.
// Remove is called first so that the write lock waits for any in-flight
// Resize/Refresh (which hold a read lock) to finish before we tear down the PTY.
func (pc *PtyClient) close() {
	pc.closeOnce.Do(pc.closeSession)
}

func (pc *PtyClient) closeSession() {
	if pc.closeSudoGroup != nil {
		defer pc.closeSudoGroup()
	}
	remote := pc.cancelState != nil && pc.cancelState.StopRequests()
	if pc.releaseWorkSession != nil {
		defer pc.releaseWorkSession()
	}
	defer func() {
		if pc.finishCancellation != nil {
			cancelled, survivors := pc.finishCancellation()
			if remote {
				log.Info().Str("command_id", pc.commandID).Str("session_id", pc.sessionID).Bool("cancelled", cancelled).Ints("survivors", survivors).Msg("Terminal cancellation completed")
			}
		}
	}()
	pc.manager.Remove(pc.sessionID)

	// Remove PID-to-session mapping before cleaning up
	if pc.cmd != nil && pc.cmd.Process != nil {
		pc.sudoRegistrationMu.Lock()
		pc.manager.untrackPID(pc.cmd.Process.Pid, pc.sudoOwner)
		pc.sudoRegistrationMu.Unlock()
	}

	if pc.cmd != nil && pc.cmd.Process != nil {
		// Keep the leader unreaped until the final signal so its SID cannot be reused.
		if pc.cmd.SysProcAttr != nil && pc.cmd.SysProcAttr.Setsid {
			if remote {
				survivors, signalled, err := commandcancel.TerminateSession(pc.cmd.Process.Pid, commandcancel.GracePeriod)
				pc.cancelState.AddSurvivors(survivors)
				if signalled {
					pc.cancelState.Observe()
				}
				if err != nil || len(survivors) > 0 {
					log.Warn().Err(err).Ints("survivors", survivors).Str("session_id", pc.sessionID).Msg("Terminal cancellation incomplete")
				}
			} else if err := commandcancel.HangupSession(pc.cmd.Process.Pid); err != nil {
				log.Warn().Err(err).Str("session_id", pc.sessionID).Msg("Terminal hangup incomplete")
			}
		} else {
			// A non-PTY child is still owned by its process handle.
			if err := pc.cmd.Process.Signal(syscall.SIGHUP); err != nil {
				log.Debug().Err(err).Msg("Terminal hangup failed")
			}
		}
		// A shell may ignore SIGHUP, and a cancelled process may be uninterruptible.
		// Waiting asynchronously preserves hangup semantics without blocking close.
		go func() { _ = commandcancel.ReapLeader(pc.cmd.Process.Pid, pc.cmd.Wait) }()
	}
	if pc.ptmx != nil {
		_ = pc.ptmx.Close()
	}

	conn, ka := pc.getConnState()
	ka.stop()
	if conn != nil {
		err := conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(5*time.Second),
		)
		if err != nil {
			log.Debug().Err(err).Msg("Failed to write close message to Websh channel.")
		}

		// Close the connection even if the close handshake failed; a broken connection must not leak its fd.
		err = conn.Close()
		if err != nil {
			log.Debug().Err(err).Msg("Failed to close Websh channel.")
		}
	}

	log.Debug().Msg("Websh channel for pty has been closed.")
}

// recovery reconnects the WebSocket while keeping the PTY session alive.
func (pc *PtyClient) recovery(ctx context.Context) error {
	// Derive from the session context so cancellation aborts the retry loop instead of blocking teardown for up to maxRecoveryTimeout.
	retryCtx, cancel := context.WithTimeout(ctx, maxRecoveryTimeout)
	defer cancel()

	b := &retry.ExponentialBackoff{
		InitialInterval: 1 * time.Second,
		MaxInterval:     30 * time.Second,
	}

	return retry.Retry(retryCtx, b, func() error {
		// The request below cannot be canceled, so do not let it wait for a grant.
		if _, err := ChildGrant(retryCtx); err != nil {
			return err
		}
		data := map[string]any{
			"session": pc.sessionID,
		}
		body, statusCode, err := pc.apiSession.Post(reconnectPtyWebsocketURL, data, 5*time.Second)
		if err != nil {
			log.Warn().Err(err).Msgf("Failed to reconnect Websh channel (status: %d), retrying...", statusCode)
			return fmt.Errorf("reconnect failed: %w", err)
		}
		if statusCode != http.StatusCreated {
			log.Warn().Msgf("Failed to reconnect Websh channel (status: %d), retrying...", statusCode)
			return fmt.Errorf("reconnect failed: unexpected status code %d", statusCode)
		}

		var resp struct {
			WebsocketURL string `json:"websocket_url"`
		}
		if err = json.Unmarshal(body, &resp); err != nil {
			log.Warn().Err(err).Msg("Failed to parse reconnect response.")
			return fmt.Errorf("unmarshal error: %w", err)
		}
		pc.url = strings.Replace(config.GlobalSettings.ServerURL, "http", "ws", 1) + resp.WebsocketURL

		sanitizedURL, err := validateWebSocketURL(pc.url)
		if err != nil {
			return retry.Permanent(err)
		}

		dialer := websocket.Dialer{
			Proxy:            utils.WebsocketProxy,
			HandshakeTimeout: handshakeTimeout,
			TLSClientConfig:  websocketTLSConfig(),
		}
		grant, err := ChildGrant(retryCtx)
		if err != nil {
			return err
		}
		bounded, finish := wsclient.Abortable(retryCtx, &dialer) // the recovery deadline also ends a handshake in flight
		conn, _, err := bounded.DialContext(retryCtx, sanitizedURL, grant.Apply(pc.requestHeader))
		finish()
		if err != nil {
			log.Warn().Err(err).Msg("Websh reconnect failed.")
			return err
		}
		closeWithGrant(ctx, grant, conn)

		// Close the replaced conn: its fd would leak otherwise, and a reader still blocked on a silently dead conn must be forced onto the new one.
		if old := pc.installConn(ctx, conn); old != nil {
			_ = old.Close()
		}
		log.Debug().Msg("Websh reconnected successfully.")
		return nil
	})
}

// validateWebSocketURL is defined in ws_url.go (cross-platform)

// getPtyUserAndEnv retrieves user information and sets environment variables.
func (pc *PtyClient) getPtyUserAndEnv() (uid, gid int, groupIds []string, env map[string]string, err error) {
	env = getDefaultEnv()

	usr, err := utils.GetSystemUser(pc.username)
	if err != nil {
		return 0, 0, nil, nil, err
	}

	currentUID := os.Geteuid()
	if currentUID != 0 || pc.username == "" {
		env["USER"] = usr.Username
		env["HOME"] = usr.HomeDir
	} else {
		env["USER"] = pc.username
		env["HOME"] = pc.homeDirectory
	}

	env["LOGNAME"] = env["USER"]
	env["MAIL"] = "/var/mail/" + env["USER"]

	uid, err = strconv.Atoi(usr.Uid)
	if err != nil {
		return 0, 0, nil, nil, fmt.Errorf("failed to convert UID: %w", err)
	}

	gid, err = strconv.Atoi(usr.Gid)
	if err != nil {
		return 0, 0, nil, nil, fmt.Errorf("failed to convert GID: %w", err)
	}

	groupIds, err = usr.GroupIds()
	if err != nil {
		return 0, 0, nil, nil, fmt.Errorf("failed to get group IDs: %w", err)
	}

	return uid, gid, groupIds, env, nil
}

// trackPID maps a session's shell pid on the manager's auth, so a sudo inside the
// session resolves to it. A no-op when auth is nil (in tests, or with sudo approval off).
func (m *TerminalManager) trackPID(pid int, session *SessionInfo) {
	if m.auth == nil {
		return
	}
	m.auth.AddPIDSessionMapping(pid, session)
}

// untrackPID removes the mapping trackPID added. A no-op when auth is nil.
func (m *TerminalManager) untrackPID(pid int, owner *SessionInfo) {
	if m.auth == nil {
		return
	}
	m.auth.removeSudoOwner(pid, owner)
}

// startTerminal opens a new terminal on every call. A failed start leaves its
// closed one on cmd, and a retry would reuse it.
func startTerminal(cmd *exec.Cmd, size *pty.Winsize) (*os.File, error) {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	return pty.StartWithSize(cmd, size)
}
