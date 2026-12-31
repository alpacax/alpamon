package runner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UserExistsError/conpty"
	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/alpacax/alpamon/v2/pkg/wsclient"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog/log"
)

const (
	bufferSize       = 8192
	channelCapacity  = 64
	sessionCloseCode = 4000
)

// PtyClient manages a ConPTY terminal session on Windows.
type PtyClient struct {
	conn               *websocket.Conn
	apiSession         *scheduler.Session
	requestHeader      http.Header
	cpty               *conpty.ConPty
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
	isRecovering       atomic.Bool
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
	// input carries governed input to the terminal one bounded write at a
	// time.
	input terminalInput
}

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
		manager:       manager,
	}
}

func (pc *PtyClient) RunPtyBackground() {
	log.Debug().Msg("Starting Websh session in background (Windows ConPTY).")
	defer safego.Recover("Websh session", nil)
	defer pc.close()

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
	if err := pc.initializeSession(ctx); err != nil {
		if ctx.Err() != nil {
			pc.cancelState.Observe()
		}
		log.Error().Err(err).Str("sessionID", pc.sessionID).Str("username", pc.username).
			Msg("Failed to initialize PTY session.")
		return
	}

	cpty := pc.cpty
	goPumps(cancel, map[string]func(){
		"Websh PTY reader":     func() { pc.readFromPty(ctx, cancel, cpty) },
		"Websh channel writer": func() { pc.writeToWebsocket(ctx, cancel) },
		"Websh channel reader": func() { pc.readFromWebsocket(ctx, cancel) },
		"Websh PTY writer":     func() { pc.writeToPty(ctx, cancel) },
		"Websh child watcher":  func() { pc.waitForChildExit(ctx, cancel) },
	})
	<-ctx.Done()
}

// waitForChildExit cancels the session when the shell inside the
// ConPTY exits (e.g. the user types `exit` in PowerShell). ConPTY's
// output pipe stays open across the child exit, so Read() alone does
// not notice—without this the websocket would linger until the
// client disconnects or idle-timeouts elsewhere fire. conpty.Wait
// polls WaitForSingleObject on the child process handle.
func (pc *PtyClient) waitForChildExit(ctx context.Context, cancel context.CancelFunc) {
	if pc.cpty == nil {
		return
	}
	exitCode, err := pc.cpty.Wait(ctx)
	if ctx.Err() != nil {
		// Context was already canceled by another goroutine (read
		// error, websocket close, etc.). Nothing to do.
		return
	}
	if err != nil {
		log.Debug().Err(err).Str("sessionID", pc.sessionID).Msg("ConPTY wait returned an error.")
	} else {
		// Debug level: Websh sessions end frequently and a clean
		// shell exit is the expected termination path.
		log.Debug().Uint32("exitCode", exitCode).Str("sessionID", pc.sessionID).
			Msg("ConPTY child shell exited; closing Websh session.")
	}
	cancel()
}

func (pc *PtyClient) initializeSession(ctx context.Context) error {
	sanitizedURL, err := validateWebSocketURL(pc.url)
	if err != nil {
		return err
	}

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
	pc.conn, _, err = bounded.DialContext(ctx, sanitizedURL, grant.Apply(pc.requestHeader))
	finish()
	if err != nil {
		return fmt.Errorf("failed to connect Websh server: %w", err)
	}
	closeWithGrant(ctx, grant, pc.conn)

	// Build command line
	shell, args := resolveShell(pc.shell, loadValidShells())
	commandLine := shell
	if len(args) > 0 {
		commandLine = shell + " " + strings.Join(args, " ")
	}

	// Inherit the parent process environment so PowerShell has the
	// Windows-specific variables it needs (SystemRoot, PSModulePath,
	// COMPUTERNAME, etc.). Missing these causes error 8009001d at
	// PowerShell startup. Filter out existing USER/USERPROFILE so our
	// overrides don't end up as duplicate keys in the conpty env.
	envSlice := filterEnv(os.Environ(), "USER", "USERPROFILE")
	envSlice = append(envSlice, "USER="+pc.username)
	if pc.homeDirectory != "" {
		envSlice = append(envSlice, "USERPROFILE="+pc.homeDirectory)
	}

	opts := []conpty.ConPtyOption{
		conpty.ConPtyDimensions(int(pc.cols), int(pc.rows)),
		conpty.ConPtyEnv(envSlice),
	}
	if pc.homeDirectory != "" {
		opts = append(opts, conpty.ConPtyWorkDir(pc.homeDirectory))
	}

	releaseStart, err := pc.workSession.beginProcessStart()
	if err != nil {
		return fmt.Errorf("work session refused terminal start: %w", err)
	}
	defer releaseStart()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !grant.Live() {
		return errGrantEnded
	}
	pc.cpty, err = conpty.Start(commandLine, opts...)
	if err != nil {
		return fmt.Errorf("failed to start ConPTY: %w", err)
	}

	pc.manager.Register(pc.sessionID, pc)
	pc.workSession.trackTerminalProcess(pc.commandID, pc.cpty.Pid())

	log.Info().Str("sessionID", pc.sessionID).Int("pid", pc.cpty.Pid()).
		Msg("ConPTY session started.")
	return nil
}

func (pc *PtyClient) readFromPty(ctx context.Context, cancel context.CancelFunc, reader io.Reader) {
	buf := make([]byte, bufferSize)
	for {
		n, err := reader.Read(buf)
		if err != nil {
			cancel()
			return
		}
		// Older Windows releases require output draining until ClosePseudoConsole returns.
		if ctx.Err() != nil {
			continue
		}
		data := append([]byte(nil), buf[:n]...)
		select {
		case pc.ptyToWs <- data:
		case <-ctx.Done():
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
	_, err := pc.cpty.Write(msg)
	return err
}

// writeTerminal writes msg to the pseudo console, which has no write
// deadline; writeChunk bounds the wait instead.
func (pc *PtyClient) writeTerminal(msg []byte) (int, error) {
	return pc.cpty.Write(msg)
}

func (pc *PtyClient) readFromWebsocket(ctx context.Context, cancel context.CancelFunc) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
			_, msg, err := pc.conn.ReadMessage()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway, sessionCloseCode) {
					log.Debug().Msg("Websh channel closed by peer.")
					cancel()
					return
				}
				// On Windows, skip WebSocket recovery for simplicity.
				cancel()
				return
			}
			if !pc.enqueueInput(ctx, msg) {
				return
			}
		}
	}
}

func (pc *PtyClient) writeToWebsocket(ctx context.Context, cancel context.CancelFunc) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-pc.ptyToWs:
			err := pc.conn.WriteMessage(websocket.BinaryMessage, msg)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				cancel()
				return
			}
		}
	}
}

// filterEnv returns a copy of env with entries whose key is in
// excludeKeys removed. Used to drop inherited parent-process values
// before re-setting them, so the child sees one definitive entry per
// key instead of two. Key comparison is case-insensitive so that
// Windows-style inherited keys (e.g. "Userprofile=…") are caught
// just like "USERPROFILE=…".
func filterEnv(env []string, excludeKeys ...string) []string {
	filtered := make([]string, 0, len(env))
outer:
	for _, e := range env {
		key, _, found := strings.Cut(e, "=")
		if !found {
			filtered = append(filtered, e)
			continue
		}
		for _, excludeKey := range excludeKeys {
			if strings.EqualFold(key, excludeKey) {
				continue outer
			}
		}
		filtered = append(filtered, e)
	}
	return filtered
}

func (pc *PtyClient) close() {
	pc.closeOnce.Do(pc.closeSession)
}

func (pc *PtyClient) closeSession() {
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
	if pc.cpty != nil {
		if err := pc.cpty.Close(); err != nil {
			log.Warn().Err(err).Str("session_id", pc.sessionID).Msg("ConPTY close failed")
		} else if remote {
			pc.cancelState.Observe()
		}
	}
	if pc.conn != nil {
		// Emit CloseNormalClosure on our end so the web client
		// treats a clean shell exit like a Unix bash exit rather
		// than an abnormal disconnect. sessionCloseCode (4000) is
		// still recognized in IsCloseError filters so a peer that
		// happens to send it is accepted silently.
		_ = pc.conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(5*time.Second),
		)
		_ = pc.conn.Close()
	}
	pc.manager.Remove(pc.sessionID)
	log.Debug().Msg("Websh ConPTY session closed.")
}

func (pc *PtyClient) Resize(rows, cols uint16) error {
	if pc.cpty == nil {
		return fmt.Errorf("ConPTY not initialized")
	}
	if err := pc.cpty.Resize(int(cols), int(rows)); err != nil {
		return err
	}
	pc.rows = rows
	pc.cols = cols
	log.Debug().Msgf("Resized ConPTY for %s to %dx%d.", pc.sessionID, rows, cols)
	return nil
}

func (pc *PtyClient) Refresh() error {
	// Windows ConPTY does not have a SIGWINCH equivalent.
	return nil
}

// TrackCommand retains the openpty command ID until the terminal closes.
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
