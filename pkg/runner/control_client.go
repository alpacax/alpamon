package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog/log"
)

const (
	controlMinConnectInterval = 5 * time.Second
	controlMaxConnectInterval = 60 * time.Second
	controlReadTimeout        = 35 * time.Minute
)

// ControlClient handles WebSocket connection for control messages (sudo_approval, etc.)
type ControlClient struct {
	Conn          *websocket.Conn
	requestHeader http.Header
	mu            sync.Mutex
	connected     bool
	dataWriter    *sync.Mutex
	writerConn    *websocket.Conn

	// keepalive and forgetGrant belong to Conn and are replaced with it.
	keepalive   *connKeepalive
	forgetGrant func()
	// grant is what Conn was opened under, nil when the installation is not protected.
	grant atomic.Pointer[agentlease.Grant]

	// connectBackoff outlives a single Connect call: the escalation after
	// repeated rejections is only visible across reconnects.
	connectBackoff *authBackoff

	// workSessions applies Work Session control messages; nil drops them.
	workSessions *WorkSessionRegistry
}

// SetWorkSessions routes Work Session control messages to registry. Call it
// before RunForever.
func (cc *ControlClient) SetWorkSessions(registry *WorkSessionRegistry) {
	cc.workSessions = registry
}

// NewControlClient creates a new ControlClient
func NewControlClient() *ControlClient {
	headers := http.Header{
		"Authorization": {fmt.Sprintf(`id="%s", key="%s"`, config.GlobalSettings.ID, config.GlobalSettings.Key)},
		"Origin":        {config.GlobalSettings.ServerURL},
		"User-Agent":    {utils.GetUserAgent("alpamon")},
	}

	return &ControlClient{
		requestHeader:  headers,
		connectBackoff: newAuthBackoff(controlMinConnectInterval, controlMaxConnectInterval),
	}
}

// GetWSPath returns the WebSocket URL for control endpoint
func (cc *ControlClient) GetWSPath() string {
	return config.GlobalSettings.ControlWSPath
}

// RunForever maintains the control WebSocket connection and handles messages
func (cc *ControlClient) RunForever(ctx context.Context) {
	if err := cc.Connect(ctx); err != nil {
		return
	}

	for {
		select {
		case <-ctx.Done():
			cc.StopWork()
			cc.closeControlConnection(nil, false)
			return
		default:
			conn, ka := cc.connState()
			if conn == nil {
				if err := cc.Connect(ctx); err != nil {
					return
				}
				continue
			}

			err := conn.SetReadDeadline(time.Now().Add(ka.readTimeoutOr(controlReadTimeout)))
			if err != nil {
				if err = cc.reconnectAfterDrop(ctx, conn); err != nil {
					return
				}
				continue
			}

			_, message, err := conn.ReadMessage()
			if err != nil {
				if ka.expired(err) {
					err = cc.reconnectAfterSilence(ctx, conn, ka)
				} else {
					err = cc.reconnectAfterDrop(ctx, conn)
				}
				if err != nil {
					return
				}
				continue
			}

			cc.dispatchConnectionMessage(conn, message)
		}
	}
}

// dispatchConnectionMessage publishes only frames from the installed
// connection. The dispatch path hands socket I/O and effects to their owners.
func (cc *ControlClient) dispatchConnectionMessage(conn *websocket.Conn, message []byte) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if cc.Conn == conn {
		cc.handleMessage(message, false)
	}
}

// conn returns the current connection, or nil when there is none.
func (cc *ControlClient) conn() *websocket.Conn {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return cc.Conn
}

// connState returns the current connection with its keepalive state.
func (cc *ControlClient) connState() (*websocket.Conn, *connKeepalive) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return cc.Conn, cc.keepalive
}

// reconnectAfterSilence drops a connection whose peer stopped answering and
// dials a new one, sending no close frame (see WebsocketClient.reconnectAfterSilence).
func (cc *ControlClient) reconnectAfterSilence(ctx context.Context, conn *websocket.Conn, ka *connKeepalive) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	log.Warn().Msgf("No response from Alpacon control websocket for %s; reconnecting.", keepaliveTimeout)

	if detached, _ := cc.detachControlConnection(conn, true); detached == nil {
		return nil
	}

	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Debug().Err(err).Msg("Failed to close the unresponsive control websocket connection.")
	}
	ka.stop()

	if err := cc.connectBackoff.waitBeforeRedial(ctx); err != nil {
		return err
	}
	return cc.Connect(ctx)
}

// Connect dials until the connection is established, and returns an error
// only when ctx ends first. Repeated rejections slow it down rather than
// stop it; see connectForever.
func (cc *ControlClient) Connect(ctx context.Context) error {
	wsPath := cc.GetWSPath()
	log.Info().Msgf("Connecting to control websocket at %s...", wsPath)

	return connectForever(ctx, cc.connectBackoff, wsPath, func() error {
		grant, err := agentlease.Agent.Wait(ctx)
		if err != nil {
			return err
		}
		conn, err := dialWebsocket(ctx, wsPath, grant.Apply(cc.requestHeader))
		if err != nil {
			var handshake *HandshakeError
			if grant != nil && errors.As(err, &handshake) && handshake.StatusCode == http.StatusForbidden {
				// The lease was refused, not the credentials. The next one can pass.
				return handshake.Err
			}
			return err
		}

		ka := newConnKeepalive()
		watchPongs(conn, ka)
		cc.mu.Lock()
		var reconcileIDs []string
		if cc.workSessions != nil {
			reconcileIDs = cc.workSessions.invalidateAll()
		}

		cc.Conn = conn
		cc.keepalive = ka
		cc.connected = true
		cc.grant.Store(grant)
		cc.forgetGrant = grant.OnEnd(func() { _ = conn.Close() })
		cc.mu.Unlock()

		goPingConn(ctx, "control keepalive", conn, ka, cc.conn)

		log.Info().Msg("Control WebSocket connection established.")
		// Control messages sent while the socket was down are lost, so every
		// tracked session is fenced until the server's state is read again.
		if cc.workSessions != nil {
			go cc.workSessions.reconcileIDs(ctx, reconcileIDs)
		}
		return nil
	})
}

// reconnectAfterDrop closes a connection that failed a read and dials a new
// one, paced by waitAfterDrop.
func (cc *ControlClient) reconnectAfterDrop(ctx context.Context, conn *websocket.Conn) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !cc.closeControlConnection(conn, true) {
		return nil
	}

	if err := cc.connectBackoff.waitAfterDrop(ctx); err != nil {
		return err
	}
	return cc.Connect(ctx)
}

// CloseAndReconnect closes current connection and reconnects
func (cc *ControlClient) CloseAndReconnect(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	cc.Close()
	return cc.Connect(ctx)
}

// detachControlConnection invalidates the exact installed generation and
// releases the pointer lock before any socket operation.
func (cc *ControlClient) detachControlConnection(expected *websocket.Conn, fence bool) (*websocket.Conn, *connKeepalive) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if expected != nil && cc.Conn != expected {
		return nil, nil
	}
	conn, keepalive := cc.Conn, cc.keepalive
	cc.Conn, cc.keepalive, cc.writerConn, cc.dataWriter = nil, nil, nil, nil
	cc.connected = false
	if cc.forgetGrant != nil {
		cc.forgetGrant()
		cc.forgetGrant = nil
	}
	cc.grant.Store(nil)
	if fence && cc.workSessions != nil {
		cc.workSessions.invalidateAll()
	}
	return conn, keepalive
}

// StopWork refuses new terminal input and process starts during shutdown,
// while sudo replies already being written can finish.
func (cc *ControlClient) StopWork() {
	if cc.workSessions != nil {
		cc.workSessions.stopWork()
	}
}

// Close cleanly closes the current WebSocket connection.
func (cc *ControlClient) Close() {
	cc.closeControlConnection(nil, true)
}

func (cc *ControlClient) closeControlConnection(expected *websocket.Conn, fence bool) bool {
	conn, keepalive := cc.detachControlConnection(expected, fence)
	if conn == nil {
		return false
	}
	keepalive.stop()
	if err := conn.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(5*time.Second)); err != nil {
		log.Debug().Err(err).Msg("Failed to write close message to control websocket.")
	}
	_ = conn.Close()
	return true
}

// WriteJSON serializes Gorilla data writes for the captured connection.
func (cc *ControlClient) WriteJSON(data any) error {
	cc.mu.Lock()
	conn := cc.Conn
	if conn == nil {
		cc.mu.Unlock()
		return fmt.Errorf("control WebSocket not connected")
	}
	if cc.writerConn != conn {
		cc.writerConn, cc.dataWriter = conn, &sync.Mutex{}
	}
	writer := cc.dataWriter
	cc.mu.Unlock()

	writer.Lock()
	defer writer.Unlock()
	if err := writeJSONWithin(conn, data); err != nil {
		log.Debug().Err(err).Msg("Failed to write JSON to control websocket.")
		return err
	}
	return nil
}

// IsConnected returns whether the client is connected
func (cc *ControlClient) IsConnected() bool {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return cc.connected && cc.Conn != nil
}

// ControlMessage represents the wrapper message from alpacon-server via Redis
type ControlMessage struct {
	Query string          `json:"query"`
	Data  json.RawMessage `json:"data"`
}

// HandleMessage processes incoming control messages
func (cc *ControlClient) HandleMessage(message []byte) {
	cc.handleMessage(message, true)
}

func (cc *ControlClient) handleMessage(message []byte, waitForEffects bool) {
	if len(message) == 0 {
		return
	}

	// First, parse the outer control message wrapper
	var ctrlMsg ControlMessage
	err := json.Unmarshal(message, &ctrlMsg)
	if err != nil {
		log.Debug().Err(err).Msg("Failed to unmarshal control message wrapper")
		return
	}

	if ctrlMsg.Query != "control" {
		log.Debug().Str("query", ctrlMsg.Query).Msg("Unknown control message query type")
		return
	}

	var kind struct {
		Type string `json:"type"`
	}
	kindErr := json.Unmarshal(ctrlMsg.Data, &kind)
	if grant := cc.grant.Load(); !meantForAgent(grant, message, "data", protocol.Preview(kind.Type), "") || !grant.Live() {
		return // Alpacon sends a safety action again, to the next connection
	}
	if kindErr == nil && isWorkSessionControl(kind.Type) {
		if cc.workSessions == nil {
			log.Warn().Str("type", protocol.Preview(kind.Type)).Msg("Work session control is not available")
			return
		}
		if waitForEffects {
			cc.workSessions.handleControl(ctrlMsg.Data)
		} else {
			cc.workSessions.dispatchControl(ctrlMsg.Data)
		}
		return
	}

	// Parse the inner data as SudoApprovalResponse
	var response SudoApprovalResponse
	err = json.Unmarshal(ctrlMsg.Data, &response)
	if err != nil {
		log.Debug().Err(err).Msg("Failed to unmarshal control message data")
		return
	}

	switch response.Type {
	case "sudo_approval_response":
		log.Debug().Str("request_id", response.RequestID).Bool("approved", response.Approved).Msg("Received sudo_approval_response")
		if authManager != nil {
			// Each failure path logs at its own level inside the handler; a client
			// that already left is a warning, not an error.
			_, _ = authManager.dispatchSudoApprovalResponse(response)
		} else {
			log.Error().Msg("AuthManager not available")
		}
	default:
		log.Debug().Str("type", response.Type).Msg("Unknown control message type")
	}
}
