package utils

import (
	"fmt"
	"os/user"
	"syscall"

	"github.com/rs/zerolog/log"
)

// DemoteOptions configures the behavior of privilege demotion
type DemoteOptions struct {
	ValidateGroup bool
}

// DemoteResult contains the result of privilege demotion
type DemoteResult struct {
	SysProcAttr *syscall.SysProcAttr
	User        *user.User
}

// Demote is a no-op on Windows. Windows does not support Unix-style
// credential demotion via setuid/setgid. Commands and sessions run as the
// service account (typically SYSTEM). Windows privilege separation requires
// CreateProcessAsUser with a logon token, which needs the user's credentials
// and is not yet implemented.
func Demote(username, groupname string, opts DemoteOptions) (*DemoteResult, error) {
	if opts.ValidateGroup && groupname == "" {
		return nil, fmt.Errorf("groupname is required")
	}
	if username == "" || groupname == "" {
		log.Debug().Msg("No username or groupname provided, running as the current user.")
		return nil, nil
	}
	log.Debug().Str("username", username).
		Msg("Privilege demotion not supported on Windows. Session will run as the service account.")
	return nil, nil
}

// DemoteExactGroup requires Unix-style credential demotion.
func DemoteExactGroup(_, _ string) (*DemoteResult, error) {
	return nil, fmt.Errorf("exact group demotion is unavailable on Windows")
}
