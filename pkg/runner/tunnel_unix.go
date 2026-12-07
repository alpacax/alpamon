//go:build !windows

package runner

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

// tunnelDaemonCredential returns nobody's credential when isRoot, or nil so the
// daemon keeps the current user.
func tunnelDaemonCredential(isRoot bool) (*syscall.Credential, error) {
	if !isRoot {
		log.Debug().Msg("Alpamon is not running as root. Tunnel daemon will run as current user.")
		return nil, nil
	}

	usr, err := user.Lookup("nobody")
	if err != nil {
		return nil, fmt.Errorf("failed to lookup nobody user: %w", err)
	}
	uid, gid, err := parseUserCredentials(usr.Uid, usr.Gid)
	if err != nil {
		return nil, fmt.Errorf("failed to parse nobody credentials: %w", err)
	}

	// Groups stays nil so Go calls setgroups(0, NULL), dropping the daemon's
	// supplementary groups; resolving them here would widen what it can reach.
	return &syscall.Credential{Uid: uid, Gid: gid}, nil
}

func parseUserCredentials(uidStr, gidStr string) (uint32, uint32, error) {
	uid, err := strconv.ParseUint(uidStr, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid uid: %w", err)
	}

	gid, err := strconv.ParseUint(gidStr, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid gid: %w", err)
	}

	return uint32(uid), uint32(gid), nil
}

// spawnTunnelDaemon starts tunnelDaemonCommand for the running Alpamon binary.
func spawnTunnelDaemon(socketPath string, socketDir *os.File, daemon *syscall.Credential) (*exec.Cmd, error) {
	executable, err := utils.SelfExecPath()
	if err != nil {
		return nil, fmt.Errorf("failed to get executable path: %w", err)
	}

	cmd, err := tunnelDaemonCommand(executable, filepath.Base(socketPath), socketDir, daemon)
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start tunnel daemon: %w", err)
	}

	if daemon != nil {
		log.Debug().Msgf("Spawned tunnel daemon for socket %s as uid %d.", socketPath, daemon.Uid)
	} else {
		log.Debug().Msgf("Spawned tunnel daemon for socket %s as the current user.", socketPath)
	}

	return cmd, nil
}

func tunnelDaemonCommand(executable, socketName string, socketDir *os.File, daemon *syscall.Credential) (*exec.Cmd, error) {
	cmd := exec.Command(executable, "tunnel-daemon", "--socket-dir-fd", "--", socketName)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: daemon}
	cmd.ExtraFiles = []*os.File{socketDir}
	env, err := utils.ProcessChildEnvironment(cmd.SysProcAttr)
	if err != nil {
		return nil, err
	}
	cmd.Env = env
	cmd.Stderr = os.Stderr
	return cmd, nil
}

// RunTunnelDaemonAt uses the inherited socket directory without traversing
// the agent's runtime parent under the daemon's credentials.
func RunTunnelDaemonAt(socketName string) error {
	if socketName == "" || socketName == "." || socketName == ".." || filepath.Base(socketName) != socketName {
		return fmt.Errorf("invalid tunnel socket name")
	}
	dir := os.NewFile(3, "tunnel socket directory")
	err := dir.Chdir()
	closeErr := dir.Close()
	if err != nil {
		return fmt.Errorf("failed to enter tunnel socket directory: %w", err)
	}
	if closeErr != nil {
		return closeErr
	}
	RunTunnelDaemon(socketName)
	return nil
}
