//go:build !windows

package runner

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/alpacax/alpamon/v2/pkg/wsclient"
	"github.com/gorilla/websocket"
)

const (
	// maxFtpHandshake bounds what the agent reads before the worker's connection is open.
	maxFtpHandshake = 64 << 10
	// ftpRelayBuffer is how much of a message each direction holds at a time.
	ftpRelayBuffer = 32 << 10
)

// ftpSession is a WebFTP channel that the agent opened for a worker. The worker
// runs as the session's user, so it gets a local stream and not the lease.
type ftpSession struct {
	server *websocket.Conn
	agent  net.Conn // the agent's end of the local stream
	worker *os.File
	grant  *agentlease.Grant
}

// openFtpSession opens the channel at target under grant.
func openFtpSession(ctx context.Context, target string, grant *agentlease.Grant) (*ftpSession, error) {
	resolved, err := validateWebSocketURL(target)
	if err != nil {
		return nil, err
	}
	agent, worker, err := localStream()
	if err != nil {
		return nil, fmt.Errorf("open local stream: %w", err)
	}
	dialer := websocket.Dialer{
		Proxy: utils.WebsocketProxy, HandshakeTimeout: handshakeTimeout, TLSClientConfig: websocketTLSConfig(),
		ReadBufferSize: ftpRelayBuffer, WriteBufferSize: ftpRelayBuffer,
	}
	bounded, finish := wsclient.Abortable(ctx, &dialer)
	server, _, err := bounded.DialContext(ctx, resolved, grant.Apply(ftpHeader(config.GlobalSettings.ServerURL)))
	finish()
	if err != nil {
		_, _ = agent.Close(), worker.Close()
		return nil, sanitizeURLError(err)
	}
	return &ftpSession{server: server, agent: agent, worker: worker, grant: grant}, nil
}

// LeaseFtpWorker prepares cmd for a session of a protected installation. It returns
// the settings to give the worker. Call started once with whether cmd started.
func LeaseFtpWorker(ctx context.Context, cmd *exec.Cmd, settings FtpWorkerConfig, grant *agentlease.Grant) (FtpWorkerConfig, func(started bool), error) {
	session, err := openFtpSession(ctx, settings.URL, grant)
	if err != nil {
		return FtpWorkerConfig{}, nil, err
	}
	cmd.ExtraFiles = []*os.File{session.worker}
	return FtpWorkerConfig{URL: ftpAgentURL, Connection: FtpConnectionConfig{AgentSocket: true}}, func(started bool) {
		if started {
			session.relay()
		} else {
			session.close()
		}
	}, nil
}

// localStream returns the two ends of a stream. No other child inherits them.
func localStream() (net.Conn, *os.File, error) {
	syscall.ForkLock.RLock()
	ends, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(ends[0])
		syscall.CloseOnExec(ends[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(ends[0]), "ftp-session")
	worker := os.NewFile(uintptr(ends[1]), "ftp-session-worker")
	defer func() { _ = file.Close() }()
	agent, err := net.FileConn(file)
	if err != nil {
		_ = worker.Close()
		return nil, nil, err
	}
	return agent, worker, nil
}

// close ends the session.
func (s *ftpSession) close() {
	_, _, _ = s.worker.Close(), s.agent.Close(), s.server.Close()
}

// relay passes messages between Alpacon and the started worker until one leaves
// or the grant ends.
func (s *ftpSession) relay() {
	_ = s.worker.Close() // the worker has its own copy
	ctx, cancel := context.WithCancel(context.Background())
	closeWithGrant(ctx, s.grant, s.server)
	safego.Go("WebFTP relay", func() {
		defer cancel()
		defer s.close()
		worker, err := acceptWorker(s.agent)
		if err != nil {
			return
		}
		ended := make(chan struct{}, 2)
		pass := func(from, to *websocket.Conn) func() {
			return func() {
				defer func() { ended <- struct{}{} }()
				passMessages(from, to)
			}
		}
		safego.Go("WebFTP relay to the worker", pass(s.server, worker), nil)
		safego.Go("WebFTP relay from the worker", pass(worker, s.server), nil)
		<-ended
	}, nil)
}

// passMessages copies messages in parts, and at the end the reason of the close.
func passMessages(from, to *websocket.Conn) {
	for {
		if err := passMessage(from, to); err != nil {
			code := websocket.CloseGoingAway
			if closed, ok := errors.AsType[*websocket.CloseError](err); ok && closed.Code != websocket.CloseAbnormalClosure && closed.Code != websocket.CloseNoStatusReceived {
				code = closed.Code
			}
			_ = to.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, ""), time.Now().Add(5*time.Second))
			return
		}
	}
}

// passMessage does not end the copy of a message that broke off.
func passMessage(from, to *websocket.Conn) error {
	kind, message, err := from.NextReader()
	if err != nil {
		return err
	}
	_ = to.SetWriteDeadline(time.Now().Add(ftpWriteTimeout))
	part, err := to.NextWriter(kind)
	if err != nil {
		return err
	}
	if _, err = io.Copy(part, movingDeadline{message, to}); err != nil {
		return err
	}
	return part.Close()
}

// movingDeadline gives the write that follows each read its own time.
type movingDeadline struct {
	io.Reader
	to *websocket.Conn
}

func (m movingDeadline) Read(p []byte) (int, error) {
	n, err := m.Reader.Read(p)
	_ = m.to.SetWriteDeadline(time.Now().Add(ftpWriteTimeout))
	return n, err
}

// acceptWorker answers the WebSocket handshake of the worker on conn.
func acceptWorker(conn net.Conn) (*websocket.Conn, error) {
	if err := conn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return nil, err
	}
	// The limit ends with the handshake: the upgrade reads from conn itself.
	buffered := bufio.NewReadWriter(bufio.NewReader(io.LimitReader(conn, maxFtpHandshake)), bufio.NewWriter(conn))
	request, err := http.ReadRequest(buffered.Reader)
	if err != nil {
		return nil, err
	}
	accept := websocket.Upgrader{
		HandshakeTimeout: handshakeTimeout,
		ReadBufferSize:   ftpRelayBuffer,
		WriteBufferSize:  ftpRelayBuffer,
		CheckOrigin:      func(*http.Request) bool { return true }, // only the worker has the other end
	}
	return accept.Upgrade(hijackedResponse{conn, buffered}, request, nil) // it clears the deadline
}

// hijackedResponse gives the upgrader a connection that no HTTP server owns.
type hijackedResponse struct {
	conn     net.Conn
	buffered *bufio.ReadWriter
}

func (hijackedResponse) Header() http.Header         { return http.Header{} }
func (hijackedResponse) Write(p []byte) (int, error) { return len(p), nil }
func (hijackedResponse) WriteHeader(int)             {}
func (r hijackedResponse) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return r.conn, r.buffered, nil
}
