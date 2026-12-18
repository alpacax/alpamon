package system

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/updater"
	"github.com/alpacax/alpamon/v2/pkg/utils"
)

var errHoldUnconfirmed = errors.New("ownership of the package hold is unknown")

func releaseHoldFailure() string {
	return "Could not release the temporary Alpamon package hold. State file: " + updater.PackageHoldPath() +
		"\nCheck the Alpamon package hold when no update is running. Release only a temporary hold, then retry."
}

func (h *SystemHandler) updateWithoutAlpamon(ctx context.Context, cmd string, refusal error) (code int, output string, err error) {
	defer func() {
		// Keep the notice and any cleanup warning alongside a timeout.
		if err != nil && common.IsTimeout(ctx) {
			err = errors.Join(err, refusal)
		}
	}()
	if utils.PackageManager == utils.PkgYum {
		cmd += " --exclude=alpamon"
	} else {
		unlock, lockErr := updater.LockPackageHold()
		if lockErr != nil {
			return 1, refusal.Error() + "\nCould not lock the Alpamon package hold.", lockErr
		}
		defer unlock()
		// An unconfirmed hold can protect OS patching, but we cannot release it.
		if err := h.releaseInterruptedHold(ctx); errors.Is(err, errHoldUnconfirmed) {
			defer func() { output += "\n" + releaseHoldFailure() }()
		} else if err != nil {
			return 1, refusal.Error() + "\n" + releaseHoldFailure(), err
		}
		release, holdErr := h.holdAlpamon(ctx)
		if release != nil {
			defer func() {
				// A timed-out update must still remove the hold it created.
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), common.SystemCmdTimeout)
				defer cancel()
				if releaseErr := release(cleanup); releaseErr != nil {
					if code == 0 {
						code = 1
					}
					err = errors.Join(err, releaseErr)
					output += "\n" + releaseHoldFailure()
				}
			}()
		}
		if holdErr != nil {
			return 1, refusal.Error() + "\nCould not exclude Alpamon from the system update.\n" + releaseHoldFailure(), holdErr
		}
	}
	code, output, err = h.runSystemUpdate(ctx, cmd)
	output = strings.TrimRight(output, "\n") + "\nAlpamon was excluded from this system update.\n" + refusal.Error()
	return code, output, err
}

func (h *SystemHandler) runHoldCommand(ctx context.Context, args ...string) (string, error) {
	code, out, err := retryWhileZypperLocked(ctx, func() (int, string, error) {
		return h.Executor.RunAsUser(ctx, "root", args[0], args[1:]...)
	})
	if code != 0 || err != nil {
		return "", commandFailed(args[0], code, err)
	}
	return out, nil
}

func packageHoldCommands() (list, hold, release []string) {
	switch utils.PackageManager {
	case utils.PkgApt:
		list = []string{"apt-mark", "showhold"}
		hold = []string{"apt-mark", "hold", "alpamon"}
		release = []string{"apt-mark", "unhold", "alpamon"}
	case utils.PkgZypper:
		list = []string{"zypper", "--non-interactive", "locks"}
		hold = []string{"zypper", "--non-interactive", "al", "alpamon"}
		release = []string{"zypper", "--non-interactive", "rl", "alpamon"}
	case utils.PkgBrew:
		list = []string{"brew", "list", "--pinned"}
		hold = []string{"brew", "pin", "alpamon"}
		release = []string{"brew", "unpin", "alpamon"}
	}
	return list, hold, release
}

func (h *SystemHandler) recoverPackageHold(ctx context.Context) error {
	if state, err := updater.PackageHold(); err != nil || state == updater.NoPackageHold {
		return err
	}
	unlock, err := updater.LockPackageHold()
	if err != nil {
		return err
	}
	defer unlock()
	return h.releaseInterruptedHold(ctx)
}

// Recheck ownership under the lock. Another invocation may have finished.
func (h *SystemHandler) releaseInterruptedHold(ctx context.Context) error {
	state, err := updater.PackageHold()
	if err != nil || state == updater.NoPackageHold {
		return err
	}
	list, _, release := packageHoldCommands()
	if list == nil {
		return errors.New("unsupported package manager")
	}
	return h.releasePackageHold(ctx, list, release, state)
}

func (h *SystemHandler) holdAlpamon(ctx context.Context) (func(context.Context) error, error) {
	list, hold, release := packageHoldCommands()
	if list == nil {
		return nil, errors.New("unsupported package manager")
	}
	if utils.PackageManager == utils.PkgBrew {
		installed, err := h.runHoldCommand(ctx, "brew", "list", "--formula", "-1")
		if err != nil || !listsAlpamon(installed) {
			return nil, err
		}
	}
	before, err := h.runHoldCommand(ctx, list...)
	if err != nil {
		return nil, err
	}
	held, scoped := alpamonHold(before)
	if held != "" {
		return nil, nil
	}
	if err := updater.SetPackageHold(updater.HoldStarted); err != nil {
		return nil, err
	}
	// After a failed command a newly visible hold may belong to an operator.
	if _, err := h.runHoldCommand(ctx, hold...); err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, errors.Join(err, updater.SetPackageHold(updater.NoPackageHold))
	}
	return func(cleanup context.Context) error {
		if scoped {
			return h.releasePackageHold(cleanup, list, release, updater.HoldConfirmed)
		}
		return h.removePackageHold(cleanup, release)
	}, updater.SetPackageHold(updater.HoldConfirmed)
}

func (h *SystemHandler) releasePackageHold(ctx context.Context, list, release []string, state updater.PackageHoldState) error {
	current, err := h.runHoldCommand(ctx, list...)
	if err != nil {
		return err
	}
	id, _ := alpamonHold(current)
	if id == "" {
		// The last process may have exited after releasing the global hold.
		return updater.SetPackageHold(updater.NoPackageHold)
	}
	if state != updater.HoldConfirmed {
		return errHoldUnconfirmed
	}
	// Removing by name can also remove repository-specific locks.
	release[len(release)-1] = id
	return h.removePackageHold(ctx, release)
}

func (h *SystemHandler) removePackageHold(ctx context.Context, release []string) error {
	// A crash after release must not authorize removing a later administrator hold.
	if err := updater.SetPackageHold(updater.NoPackageHold); err != nil {
		return err
	}
	if _, err := h.runHoldCommand(ctx, release...); err != nil {
		return errors.Join(err, updater.SetPackageHold(updater.HoldStarted))
	}
	return nil
}

func alpamonHold(output string) (id string, scoped bool) {
	if utils.PackageManager != utils.PkgZypper {
		if listsAlpamon(output) {
			return "alpamon", false
		}
		return "", false
	}
	// Only a package lock across all repositories covers the update.
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Split(line, "|")
		if len(fields) < 2 || strings.TrimSpace(fields[1]) != "alpamon" {
			continue
		}
		scoped = true
		if len(fields) < 4 || strings.TrimSpace(fields[2]) != "package" || strings.TrimSpace(fields[3]) != "(any)" {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(fields[0])); err == nil && n > 0 {
			return strconv.Itoa(n), true
		}
	}
	return "", scoped
}

func listsAlpamon(output string) bool {
	for line := range strings.SplitSeq(output, "\n") {
		name := strings.TrimSpace(line)
		if name == "alpamon" || (utils.PackageManager == utils.PkgBrew && strings.HasSuffix(name, "/alpamon")) {
			return true
		}
	}
	return false
}
