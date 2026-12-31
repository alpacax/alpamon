package terminal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

// TerminalHandler handles PTY and FTP terminal commands
type TerminalHandler struct {
	*common.BaseHandler
	apiSession *scheduler.Session
	manager    *runner.TerminalManager
	demote     func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error)
}

// NewTerminalHandler creates a new terminal handler
func NewTerminalHandler(cmdExecutor common.CommandExecutor, apiSession *scheduler.Session, manager *runner.TerminalManager) *TerminalHandler {
	h := &TerminalHandler{
		BaseHandler: common.NewBaseHandler(
			common.Terminal,
			[]common.CommandType{
				common.OpenPty,
				common.OpenFtp,
				common.ResizePty,
				common.RefreshPty,
			},
			cmdExecutor,
		),
		apiSession: apiSession,
		manager:    manager,
		demote:     utils.Demote,
	}
	return h
}

// Execute runs the terminal command
func (h *TerminalHandler) Execute(ctx context.Context, cmd string, args *common.CommandArgs) (int, string, error) {
	switch cmd {
	case common.OpenPty.String():
		return h.handleOpenPTY(ctx, args)
	case common.OpenFtp.String():
		return h.handleOpenFTP(ctx, args)
	case common.ResizePty.String():
		return h.handleResizePTY(args)
	case common.RefreshPty.String():
		return h.handleRefreshPTY(args)
	default:
		return 1, "", fmt.Errorf("unknown terminal command: %s", cmd)
	}
}

// Validate checks if the arguments are valid for the command
func (h *TerminalHandler) Validate(cmd string, args *common.CommandArgs) error {
	switch cmd {
	case common.OpenPty.String():
		data := PTYData{
			SessionID:     args.SessionID,
			URL:           args.URL,
			Username:      args.Username,
			Groupname:     args.Groupname,
			HomeDirectory: args.HomeDirectory,
			Rows:          int(args.Rows),
			Cols:          int(args.Cols),
		}
		return h.ValidateStruct(data)

	case common.OpenFtp.String():
		data := FTPData{
			SessionID:     args.SessionID,
			URL:           args.URL,
			Username:      args.Username,
			Groupname:     args.Groupname,
			HomeDirectory: args.HomeDirectory,
		}
		return h.ValidateStruct(data)

	case common.ResizePty.String():
		data := ResizePTYData{
			SessionID: args.SessionID,
			Rows:      int(args.Rows),
			Cols:      int(args.Cols),
		}
		return h.ValidateStruct(data)

	case common.RefreshPty.String():
		data := RefreshPTYData{
			SessionID: args.SessionID,
		}
		return h.ValidateStruct(data)

	default:
		return fmt.Errorf("unknown terminal command: %s", cmd)
	}
}

// handleOpenPTY opens a new PTY terminal session
func (h *TerminalHandler) handleOpenPTY(ctx context.Context, args *common.CommandArgs) (int, string, error) {
	err := h.Validate(common.OpenPty.String(), args)
	if err != nil {
		return 1, fmt.Sprintf("openpty: Not enough information. %s", err.Error()), nil
	}

	data := protocol.CommandData{
		SessionID:     args.SessionID,
		URL:           args.URL,
		Username:      args.Username,
		Groupname:     args.Groupname,
		HomeDirectory: args.HomeDirectory,
		Shell:         args.Shell,
		Rows:          uint16(args.Rows),
		Cols:          uint16(args.Cols),
	}

	log.Info().
		Str("sessionID", data.SessionID).
		Str("username", data.Username).
		Uint16("rows", data.Rows).
		Uint16("cols", data.Cols).
		Str("shell", data.Shell).
		Msg("Opening PTY terminal")

	ptyClient := runner.NewPtyClient(data, h.apiSession, h.manager)
	ptyClient.TrackCommand(ctx, args.CommandID)
	go ptyClient.RunPtyBackground()

	return 0, "Spawned a pty terminal.", nil
}

// handleOpenFTP opens a new FTP session
func (h *TerminalHandler) handleOpenFTP(ctx context.Context, args *common.CommandArgs) (int, string, error) {
	err := h.Validate(common.OpenFtp.String(), args)
	if err != nil {
		return 1, fmt.Sprintf("openftp: Not enough information. %s", err.Error()), nil
	}

	log.Info().
		Str("sessionID", args.SessionID).
		Str("username", args.Username).
		Str("server", runner.ServerHostFromURL(args.URL)).
		Msg("Opening FTP session")

	result, err := h.demote(args.Username, args.Groupname, utils.DemoteOptions{ValidateGroup: true})
	if err != nil {
		log.Debug().Err(err).Msg("Failed to get demote permission")
		return 1, fmt.Sprintf("openftp: Failed to get demoted permission. %v", err), nil
	}

	var sysProcAttr *syscall.SysProcAttr
	var homeDirectory string
	if result != nil {
		sysProcAttr = result.SysProcAttr
		if result.User != nil {
			homeDirectory = result.User.HomeDir
		}
	}
	// utils.Demote is a no-op on Windows, so result is nil and the
	// homeDirectory above never gets populated. Fall back to the home
	// directory carried in the protocol message: alpacon-server sends
	// SystemUser.directory here, which is the user's real home.
	if homeDirectory == "" {
		homeDirectory = args.HomeDirectory
	}

	executable, err := utils.SelfExecPath()
	if err != nil {
		log.Debug().Err(err).Msg("Failed to get executable path")
		return 1, fmt.Sprintf("openftp: Failed to get executable path. %v", err), nil
	}

	// Read here rather than in the worker, which runs as the session's user.
	settings, err := runner.PrepareFtpWorkerConfig(args.URL, config.GlobalSettings.CaCert)
	if err != nil {
		log.Error().Err(err).Msg("Failed to prepare the ftp worker's connection settings")
		return 1, fmt.Sprintf("openftp: Failed to prepare connection settings. %v", err), nil
	}

	cmd := ftpWorkerCommand(executable, homeDirectory, args.Username, runner.FtpWorkerArgs(
		config.GlobalSettings.ServerURL,
		homeDirectory,
		config.GlobalSettings.SSLVerify,
	))
	grant, err := runner.ChildGrant(ctx)
	if err != nil {
		return 1, fmt.Sprintf("openftp: Failed to prepare connection settings. %v", err), nil
	}
	started := func(bool) {}
	if grant != nil {
		settings, started, err = runner.LeaseFtpWorker(ctx, cmd, settings, grant)
		if err != nil {
			log.Error().Err(err).Msg("Failed to open the session for the ftp worker")
			return 1, fmt.Sprintf("openftp: Failed to open the session. %v", err), nil
		}
	} else if runtime.GOOS != "windows" && settings.Connection.ProxyURL != "" {
		socket, err := runner.OpenFtpProxySocket(ctx, settings.URL, config.GlobalSettings.ServerURL, settings.Connection.ProxyURL)
		if err != nil {
			return 1, fmt.Sprintf("openftp: %v", err), nil
		}
		defer func() { _ = socket.Close() }()
		cmd.ExtraFiles = []*os.File{socket}
		settings.Connection = runner.FtpConnectionConfig{ProxySocket: true}
	}
	payload, _ := json.Marshal(settings)
	cmd.Stdin = bytes.NewReader(payload)
	cmd.SysProcAttr = sysProcAttr
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if !grant.Live() {
		started(false)
		return 1, "openftp: The connection that delivered the command ended before the worker started.", nil
	}
	err = cmd.Start()
	started(err == nil)
	if err != nil {
		log.Debug().Err(err).Msg("Failed to start ftp worker process")
		return 1, fmt.Sprintf("openftp: Failed to start ftp worker process. %v", err), nil
	}

	// Track the worker so graceful shutdown can reap it. systemd's KillMode=process
	// signals only the main agent, so without this an `alpamon ftp` child would be
	// orphaned across a restart.
	done := runner.RegisterFtpWorker(args.SessionID, cmd)
	forget := runner.StopFtpWorkerWithGrant(grant, args.SessionID, cmd)
	go func() {
		_ = cmd.Wait()
		forget()
		close(done)
		runner.UnregisterFtpWorker(args.SessionID, cmd)
	}()

	return 0, "Spawned a ftp terminal.", nil
}

// handleResizePTY resizes a PTY terminal
func (h *TerminalHandler) handleResizePTY(args *common.CommandArgs) (int, string, error) {
	log.Info().
		Str("sessionID", args.SessionID).
		Int("rows", int(args.Rows)).
		Int("cols", int(args.Cols)).
		Msg("Resizing PTY")

	err := h.manager.Resize(args.SessionID, uint16(args.Rows), uint16(args.Cols))
	if err != nil {
		return 1, err.Error(), nil
	}

	return 0, fmt.Sprintf("Resized terminal for %s to %dx%d.", args.SessionID, args.Cols, args.Rows), nil
}

// handleRefreshPTY sends SIGWINCH to the PTY process to force a terminal redraw
// without changing the terminal size. This is used after WebSocket reconnection
// to make the shell refresh its display.
func (h *TerminalHandler) handleRefreshPTY(args *common.CommandArgs) (int, string, error) {
	log.Info().
		Str("sessionID", args.SessionID).
		Msg("Refreshing PTY")

	err := h.manager.Refresh(args.SessionID)
	if err != nil {
		return 1, err.Error(), nil
	}

	return 0, fmt.Sprintf("Refreshed terminal for %s.", args.SessionID), nil
}

func ftpWorkerCommand(executable, home, username string, args []string) *exec.Cmd {
	cmd := exec.Command(executable, args...)
	if runtime.GOOS == "windows" {
		cmd.Env = utils.WithoutPluginEnvironment()
	} else {
		cmd.Env = utils.MinimalChildEnvironment(home, username)
		for _, key := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
			if value, ok := os.LookupEnv(key); ok {
				cmd.Env = append(cmd.Env, key+"="+value)
			}
		}
	}
	return cmd
}
