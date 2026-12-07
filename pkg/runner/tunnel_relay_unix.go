//go:build !windows

package runner

import (
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

const (
	// Bounds on the wait for the freshly spawned daemon to accept.
	daemonReadyTimeout      = 5 * time.Second
	daemonReadyPollInterval = 100 * time.Millisecond
	daemonReadyDialTimeout  = time.Second

	// How long the daemon gets to exit after SIGTERM before it is killed.
	daemonStopGrace = 10 * time.Second
	// Leave space for the NUL terminator in sockaddr_un.sun_path.
	tunnelSocketPathLimit = len(unix.RawSockaddrUnix{}.Path) - 1
)

// startTunnelRelay spawns the per-session tunnel daemon (demoted to nobody when
// Alpamon runs as root), which relays every stream over UDS.
// daemonMu serializes it against stopTunnelRelay: a concurrent closetunnel
// either waits for the spawn and then kills it, or wins the lock first and
// the closed context stops the spawn from happening at all.
func (tc *TunnelClient) startTunnelRelay() error {
	tc.daemonMu.Lock()
	defer tc.daemonMu.Unlock()

	if err := tc.ctx.Err(); err != nil {
		return fmt.Errorf("tunnel session closed before relay start: %w", err)
	}

	if !IsValidSessionID(tc.sessionID) {
		return fmt.Errorf("invalid session ID for tunnel daemon socket")
	}

	daemonCred, err := tunnelDaemonCredential(os.Getuid() == 0)
	if err != nil {
		return fmt.Errorf("failed to get tunnel daemon credentials: %w", err)
	}

	socketDir, socketPath, tempDir, err := prepareTunnelSocket(utils.RunDir(), rand.Text()+".sock", daemonCred)
	if err != nil {
		return fmt.Errorf("failed to ensure tunnel socket directory: %w", err)
	}
	defer func() { _ = socketDir.Close() }()
	cmd, err := spawnTunnelDaemon(socketPath, socketDir, daemonCred)
	if err != nil {
		removeTunnelSocketTempDir(tempDir)
		return fmt.Errorf("failed to spawn tunnel daemon: %w", err)
	}
	tc.daemonCmd = cmd
	tc.daemonSocket = socketPath

	if err := tc.waitForDaemonReady(); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = utils.RemoveSocket(tc.daemonSocket)
		removeTunnelSocketTempDir(tempDir)
		// Cleared so a later stopTunnelRelay is a no-op instead of
		// re-signaling and re-Waiting the already-reaped process.
		tc.daemonCmd = nil
		tc.daemonSocket = ""
		return fmt.Errorf("tunnel daemon not ready: %w", err)
	}
	tc.daemonTempDir = tempDir

	log.Info().Msgf("Tunnel daemon ready for session %s, socket: %s.", tc.sessionID, tc.daemonSocket)
	return nil
}

func prepareTunnelSocket(runDir, socketName string, daemon *syscall.Credential) (*os.File, string, string, error) {
	var tempDir string
	socketPath := filepath.Join(runDir, tunnelSocketDirName, socketName)
	if len(socketPath) > tunnelSocketPathLimit {
		var err error
		tempDir, err = os.MkdirTemp("/tmp", "alpamon-relay-")
		if err != nil {
			return nil, "", "", fmt.Errorf("failed to create a short tunnel runtime directory: %w", err)
		}
		runDir = tempDir
		socketPath = filepath.Join(runDir, tunnelSocketDirName, socketName)
		if len(socketPath) > tunnelSocketPathLimit {
			removeTunnelSocketTempDir(tempDir)
			return nil, "", "", fmt.Errorf("tunnel socket path is %d bytes, exceeding the Unix socket limit of %d bytes", len(socketPath), tunnelSocketPathLimit)
		}
	}
	dir, err := ensureTunnelSocketDir(runDir, daemon)
	if err != nil {
		removeTunnelSocketTempDir(tempDir)
		return nil, "", "", err
	}
	return dir, socketPath, tempDir, nil
}

func removeTunnelSocketTempDir(dir string) {
	if dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			log.Warn().Err(err).Msg("Failed to remove temporary tunnel runtime directory.")
		}
	}
}

// waitForDaemonReady polls the daemon socket until it accepts. It gives up as
// soon as the session context is canceled: daemonMu is held for the whole wait,
// so a blocking poll would stall Close for the full timeout.
func (tc *TunnelClient) waitForDaemonReady() error {
	deadline := time.After(daemonReadyTimeout)
	ticker := time.NewTicker(daemonReadyPollInterval)
	defer ticker.Stop()

	// DialContext, not net.Dial: a plain dial on a socket whose accept queue is
	// full blocks, and the select below cannot run until it returns.
	dialer := &net.Dialer{Timeout: daemonReadyDialTimeout}

	for {
		conn, err := dialer.DialContext(tc.ctx, "unix", tc.daemonSocket)
		if err == nil {
			_ = conn.Close()
			return nil
		}

		select {
		case <-tc.ctx.Done():
			return fmt.Errorf("tunnel session closed while waiting for daemon socket %s: %w", tc.daemonSocket, tc.ctx.Err())
		case <-deadline:
			return fmt.Errorf("timeout waiting for daemon socket %s", tc.daemonSocket)
		case <-ticker.C:
		}
	}
}

// dialTunnelTarget connects to the tunnel daemon via UDS and sends the target address.
func (tc *TunnelClient) dialTunnelTarget(targetAddr string) (net.Conn, error) {
	conn, err := net.Dial("unix", tc.daemonSocket)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to daemon socket: %w", err)
	}

	if _, err := fmt.Fprintf(conn, "%s\n", targetAddr); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("failed to send target address to daemon: %w", err)
	}

	return conn, nil
}

func (tc *TunnelClient) stopTunnelRelay() {
	tc.daemonMu.Lock()
	defer tc.daemonMu.Unlock()

	// Local copy so the Wait goroutine below cannot observe the nil
	// assignment at the end of this function.
	cmd := tc.daemonCmd
	if cmd == nil || cmd.Process == nil {
		return
	}

	log.Info().Msgf("Stopping tunnel daemon for session %s...", tc.sessionID)

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		log.Debug().Err(err).Msg("SIGTERM failed for tunnel daemon, trying SIGKILL.")
		_ = cmd.Process.Kill()
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	select {
	case <-done:
		log.Info().Msg("Tunnel daemon stopped.")
	case <-time.After(daemonStopGrace):
		_ = cmd.Process.Kill()
		log.Warn().Msg("Tunnel daemon killed after timeout.")
	}

	_ = utils.RemoveSocket(tc.daemonSocket) // The daemon's Close already removed it unless the daemon was killed.
	removeTunnelSocketTempDir(tc.daemonTempDir)
	tc.daemonTempDir = ""
	tc.daemonCmd = nil
}
