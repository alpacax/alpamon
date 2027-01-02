package updater

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/svcdef"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// maxAcceptableRestartDelay bounds how long the server may stay unreachable after
// the self-update exit; a slower restart is healed to register's defaults, not trusted.
const maxAcceptableRestartDelay = 60 * time.Second

// recoveryConfigurer is the RecoveryActions/SetRecoveryActions subset that
// ensureRecoveryRestart needs—implemented by scmRecovery in production and a
// fake in tests, so the self-heal path runs without a live SCM.
type recoveryConfigurer interface {
	RecoveryActions() ([]mgr.RecoveryAction, error)
	SetRecoveryActions(actions []mgr.RecoveryAction, resetPeriod uint32) error
}

// Check the same installation the service will use on restart before
// downloading a program or removing a previous one.
func checkInstallationForUpdate(target string) error {
	release, err := utils.PinInstallation()
	if err != nil {
		return abortf("Windows installation check failed before update. %s", utils.UpdateCheckReason(err))
	}
	defer release()
	// Older releases use data as soon as it exists, even if the updater
	// created it only for a marker and the database is elsewhere.
	if target != "" && utils.CheckInstallationIdentity != nil {
		order := CompareVersions(target, "2.14.0")
		if order < 0 || order == 0 && strings.Contains(target, "-") {
			path, err := utils.CheckInstallationIdentity()
			if err != nil {
				return err
			}
			if !strings.EqualFold(filepath.Dir(path), utils.DataDir()) {
				return abortf("choose 2.14.0 or later to keep the installation identity in the service working directory")
			}
		}
	}
	return nil
}

// ensureSelfRestartable aborts the self-update unless a relaunch is guaranteed
// afterward—otherwise the replaced binary stays dead and a remote-only server
// goes unreachable. Preflight only: config drift or a failure streak past the
// first action can still leave the service stopped—permanently so when the reset
// period is INFINITE, since the failure count never ages out and the third update
// lands on NoAction. Undetectable here: mgr.RecoveryActions() omits the reset period.
func ensureSelfRestartable() error {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		// Deliberately stricter than runningAsWindowsService(), which assumes
		// interactive on this error: guessing interactive on a real service would
		// skip the restart check and leave the replaced binary with nothing to relaunch it.
		return abortf("failed to determine service mode: %w", err)
	}
	if !isSvc {
		return nil
	}

	// Open with least access; mgr.Connect/OpenService would demand *_ALL_ACCESS.
	// scmRecovery escalates to write access only when a heal is required.
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return abortf("failed to connect to service manager: %w", err)
	}
	defer func() { _ = windows.CloseServiceHandle(scm) }()

	rc := &scmRecovery{scm: scm, name: svcdef.ServiceName}
	if err := rc.openQuery(); err != nil {
		return abortf("failed to open service %q: %w", svcdef.ServiceName, err)
	}
	defer rc.close()

	return ensureRecoveryRestart(rc)
}

// scmRecovery opens each SCM handle with the least access the call needs, so the
// read path never demands SERVICE_CHANGE_CONFIG. It satisfies recoveryConfigurer.
type scmRecovery struct {
	scm   windows.Handle
	name  string
	query *mgr.Service // opened with SERVICE_QUERY_CONFIG
}

func (r *scmRecovery) openQuery() error {
	h, err := r.openService(windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return err
	}
	r.query = &mgr.Service{Name: r.name, Handle: h}
	return nil
}

func (r *scmRecovery) openService(access uint32) (windows.Handle, error) {
	namePtr, err := windows.UTF16PtrFromString(r.name)
	if err != nil {
		return 0, err
	}
	return windows.OpenService(r.scm, namePtr, access)
}

func (r *scmRecovery) close() {
	if r.query != nil {
		_ = r.query.Close()
	}
}

func (r *scmRecovery) RecoveryActions() ([]mgr.RecoveryAction, error) {
	return r.query.RecoveryActions()
}

// SetRecoveryActions opens a dedicated write handle so the read path stays
// query-only. SERVICE_START is required alongside SERVICE_CHANGE_CONFIG because
// the restored policy sets an SC_ACTION_RESTART action.
func (r *scmRecovery) SetRecoveryActions(actions []mgr.RecoveryAction, resetPeriod uint32) error {
	h, err := r.openService(windows.SERVICE_CHANGE_CONFIG | windows.SERVICE_START)
	if err != nil {
		return err
	}
	s := &mgr.Service{Name: r.name, Handle: h}
	defer func() { _ = s.Close() }()
	return s.SetRecoveryActions(actions, resetPeriod)
}

// ensureRecoveryRestart passes when rc's first recovery action is a prompt
// restart, otherwise self-heals register's defaults and trusts only a confirming
// re-query. Any SCM error aborts (fail-closed).
func ensureRecoveryRestart(rc recoveryConfigurer) error {
	actions, err := rc.RecoveryActions()
	if err != nil {
		return abortf("failed to query recovery actions: %w", err)
	}
	if firstActionRestarts(actions) {
		return nil
	}

	// register already applies exactly this config, but SetRecoveryActions replaces
	// the whole array—record what's lost, since this log is the only way back.
	log.Warn().Strs("replaced", describeActions(actions)).
		Msg("First SCM recovery action is not a prompt restart; restoring the defaults set by 'alpamon register'.")
	defaults := svcdef.DefaultRecoveryActions()
	if err := rc.SetRecoveryActions(defaults, svcdef.RecoveryResetSeconds); err != nil {
		return abortf("a prompt automatic restart is not configured and restoring it failed: %w; run 'alpamon register' to configure it", err)
	}

	actions, err = rc.RecoveryActions()
	if err != nil {
		return abortf("failed to verify restored recovery actions: %w", err)
	}
	if !firstActionRestarts(actions) {
		return abortf("a prompt automatic restart is still not configured after restoring defaults; run 'alpamon register' to configure it")
	}
	log.Info().Msg("SCM recovery actions restored and verified.")
	return nil
}

// abortf formats a fail-closed reason under the shared "self-update aborted" prefix.
func abortf(format string, args ...any) error {
	return fmt.Errorf("self-update aborted: "+format, args...)
}

// describeActions renders recovery actions for the overwrite log; mgr encodes
// RecoveryAction.Type as a bare int that means nothing to a reader.
func describeActions(actions []mgr.RecoveryAction) []string {
	out := make([]string, len(actions))
	for i, a := range actions {
		var name string
		switch a.Type {
		case mgr.NoAction:
			name = "none"
		case mgr.ComputerReboot:
			name = "reboot"
		case mgr.ServiceRestart:
			name = "restart"
		case mgr.RunCommand:
			name = "run-command"
		default:
			name = fmt.Sprintf("unknown(%d)", a.Type)
		}
		out[i] = fmt.Sprintf("%s after %s", name, a.Delay)
	}
	return out
}

// firstActionRestarts reports whether the first recovery action restarts the
// service soon enough to count as a guarantee—SCM applies element [N-1] on the
// Nth failure, and the self-update exit is failure 1 in steady state.
func firstActionRestarts(actions []mgr.RecoveryAction) bool {
	return len(actions) > 0 &&
		actions[0].Type == mgr.ServiceRestart &&
		actions[0].Delay <= maxAcceptableRestartDelay
}
