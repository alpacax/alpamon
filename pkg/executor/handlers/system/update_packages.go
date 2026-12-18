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

var (
	errHoldUnconfirmed = errors.New("package hold ownership is unknown")
	errHoldState       = errors.New("the package hold state is unreadable")
	errHoldAcquire     = errors.New("the temporary package hold failed")
	errHoldLock        = errors.New("the package hold state could not be locked")
)

func holdFailure(err error) string {
	path := ". State file: " + updater.PackageHoldPath()
	if errors.Is(err, updater.ErrPackageHoldBusy) {
		return "Alpamon skipped because " + updater.ErrPackageHoldBusy.Error() + path
	}
	cause := "Could not release the temporary Alpamon package hold"
	for _, known := range []error{errHoldState, errHoldUnconfirmed, errHoldAcquire, errHoldLock} {
		if errors.Is(err, known) {
			cause = "Alpamon skipped because " + known.Error()
			break
		}
	}
	return cause + path +
		"\nCheck the Alpamon package hold when no update is running. Release only a temporary hold, then retry."
}

// A failed probe and a failed recovery both exclude only Alpamon. When the
// record or lock is unavailable, leave the package manager's holds untouched.
func (h *SystemHandler) updateWithoutAlpamon(ctx context.Context, cmd string, refusal, holdErr error) (code int, output string, err error) {
	defer func() {
		if holdErr != nil {
			output += "\n" + holdFailure(holdErr)
		}
		if common.IsTimeout(ctx) {
			err = errors.Join(err, ctx.Err(), refusal)
		}
	}()
	if utils.PackageManager == utils.PkgYum {
		cmd += " --exclude=alpamon"
	} else if holdErr == nil {
		release, acquireErr := h.holdAlpamon(ctx)
		if release != nil {
			defer func() {
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), common.SystemCmdTimeout)
				defer cancel()
				if releaseErr := release(cleanup); releaseErr != nil {
					holdErr = releaseErr
				}
			}()
		}
		if acquireErr != nil {
			holdErr = errors.Join(errHoldAcquire, acquireErr)
		}
	}

	if holdErr == nil || utils.PackageManager == utils.PkgYum {
		code, output, err = h.runSystemUpdate(ctx, cmd)
	} else if done := h.useExistingHold(ctx); done != nil {
		defer done()
		code, output, err = h.runSystemUpdate(ctx, cmd)
	} else if utils.PackageManager == utils.PkgBrew && ctx.Err() == nil {
		code, output, err = h.upgradeOtherBrewPackages(ctx)
	} else {
		output = "System update skipped because Alpamon could not be excluded."
		if refusal != nil {
			output = refusal.Error() + "\n" + output
		}
		return 1, output, errors.Join(holdErr, ctx.Err())
	}
	output = strings.TrimRight(output, "\n") + "\nAlpamon was excluded from this system update."
	if refusal != nil {
		output += "\n" + refusal.Error()
	}
	return code, output, err
}

// The owner can finish its own transaction while ours is running. Protect
// the hold from release before checking the package list.
func (h *SystemHandler) useExistingHold(ctx context.Context) func() {
	if ctx.Err() != nil {
		return nil
	}
	done, err := updater.UsePackageHold()
	if err != nil {
		return nil
	}
	list, _, _ := packageHoldCommands()
	current, err := h.runHoldCommand(ctx, list...)
	id, _ := alpamonHold(current)
	if err != nil || id == "" {
		done()
		return nil
	}
	return done
}

// If pinning is unavailable, name the remaining packages explicitly. An
// empty argument list would upgrade everything, including Alpamon.
func (h *SystemHandler) upgradeOtherBrewPackages(ctx context.Context) (int, string, error) {
	// RunAsUser combines both streams. Only stdout contains package names.
	code, out, err := h.Executor.RunAsUser(ctx, "root", "sh", "-c", "brew outdated --quiet 2>/dev/null")
	if code != 0 || err != nil {
		return code, "Could not list outdated Homebrew packages.", err
	}
	args := []string{"upgrade", "--"}
	for name := range strings.FieldsSeq(out) {
		if !listsAlpamon(name) {
			args = append(args, name)
		}
	}
	if len(args) == 2 {
		return 0, "", nil
	}
	return h.Executor.RunAsUser(ctx, "root", "brew", args...)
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
	if utils.PackageManager == utils.PkgNone {
		return nil
	}
	unlock, err := updater.LockPackageHold()
	if err != nil {
		return errors.Join(errHoldLock, err)
	}
	defer unlock()
	return h.releaseInterruptedHold(ctx)
}

// Recheck ownership under the lock. Another invocation may have finished.
func (h *SystemHandler) releaseInterruptedHold(ctx context.Context) error {
	state, err := updater.PackageHold()
	if err != nil {
		return errors.Join(errHoldState, err)
	}
	if state == updater.NoPackageHold {
		return nil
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
		if holdInterrupted(ctx, err) {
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

func holdInterrupted(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (h *SystemHandler) removePackageHold(ctx context.Context, release []string) error {
	unlock, err := updater.LockPackageRelease()
	if err != nil {
		return err
	}
	defer unlock()
	// A crash after release must not authorize removing a later administrator hold.
	if err := updater.SetPackageHold(updater.NoPackageHold); err != nil {
		return err
	}
	if _, err := h.runHoldCommand(ctx, release...); err != nil {
		// Retry a definite failure next time. An interrupted command may
		// have succeeded, so a later hold could belong to someone else.
		state := updater.HoldConfirmed
		if holdInterrupted(ctx, err) {
			state = updater.HoldStarted
		}
		return errors.Join(err, updater.SetPackageHold(state))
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
