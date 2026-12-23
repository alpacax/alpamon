package system

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/updater"
	"github.com/alpacax/alpamon/v2/pkg/utils"
)

var (
	errHoldUnconfirmed = errors.New("package hold ownership is unknown")
	errHoldState       = errors.New("the package hold state is unreadable")
	errHoldWrite       = errors.New("the package hold state could not be saved")
	errHoldAcquire     = errors.New("the temporary package hold failed")
	errHoldLock        = errors.New("the package hold state could not be locked")
)

func holdFailure(err error) string {
	if errors.Is(err, agentlease.ErrEnded) {
		return agentlease.ErrEnded.Error()
	}
	path := ". State file: " + updater.PackageHoldPath()
	if errors.Is(err, updater.ErrPackageHoldBusy) {
		return "Alpamon skipped because " + updater.ErrPackageHoldBusy.Error() + path
	}
	cause := "Could not release the temporary Alpamon package hold"
	for _, known := range []error{errHoldState, errHoldWrite, errHoldUnconfirmed, errHoldAcquire, errHoldLock} {
		if errors.Is(err, known) {
			cause = "Alpamon skipped because " + known.Error()
			break
		}
	}
	return cause + path +
		"\nCheck the Alpamon package hold when no update is running. Release only a temporary hold, then retry."
}

// Only a TLS refusal needs an exclusion. A broken recovery record must not
// prevent the package manager from holding Alpamon for this transaction.
func (h *SystemHandler) updateWithoutAlpamon(ctx context.Context, cmd string, refusal error) (code int, output string, err error) {
	unlock, holdErr := updater.LockPackageHold()
	if holdErr == nil {
		defer unlock()
		holdErr = h.releaseInterruptedHold(ctx)
	} else {
		holdErr = errors.Join(errHoldLock, holdErr)
	}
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
	} else {
		// The hold may belong to an update that could not write the record.
		// Protect it before inspecting the package list, even as lock owner.
		done, guardErr := usePackageHold(ctx)
		if guardErr != nil {
			if ctx.Err() != nil {
				return 1, refusal.Error(), ctx.Err()
			}
			holdErr = errors.Join(errHoldLock, guardErr)
		}
		save := recordHold(ctx)
		if holdErr != nil {
			save = skipHoldRecord
		}
		var release func(context.Context) error
		defer func() {
			if release == nil {
				return
			}
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), common.SystemCmdTimeout)
			defer cancel()
			if releaseErr := release(cleanup); releaseErr != nil {
				holdErr = releaseErr
			}
		}()
		if done != nil {
			// Drop our shared lock before attempting the exclusive release.
			defer done()
		}
		release, acquireErr := h.holdAlpamon(ctx, save)
		if acquireErr != nil {
			holdErr = acquireErr
		}
		// A failed record write or uncertain ownership still leaves a hold.
		if acquireErr != nil && release == nil && !errors.Is(acquireErr, errHoldUnconfirmed) {
			holdErr = errors.Join(errHoldAcquire, acquireErr)
			if ctx.Err() != nil {
				return 1, refusal.Error(), holdErr
			}
			if utils.PackageManager == utils.PkgBrew {
				return h.upgradeOtherBrewPackages(ctx, refusal)
			}
			return 1, skipNotice(refusal), holdErr
		}
	}
	code, output, err = h.runSystemUpdate(ctx, cmd)
	return code, exclusionNotice(output, refusal), err
}

// A release already in progress can invalidate the next hold lookup.
// Wait only for the release, never for the other update's transaction.
func usePackageHold(ctx context.Context) (func(), error) {
	for {
		done, err := updater.UsePackageHold()
		if !errors.Is(err, updater.ErrPackageHoldBusy) {
			return done, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func exclusionNotice(output string, refusal error) string {
	return strings.TrimRight(output, "\n") + "\nAlpamon was excluded from this system update.\n" + refusal.Error()
}

func skipNotice(refusal error) string {
	return updater.SystemUpdateSkippedPrefix + "\n" + refusal.Error()
}

// If pinning is unavailable, name the remaining packages explicitly. An
// empty argument list would upgrade everything, including Alpamon.
func (h *SystemHandler) upgradeOtherBrewPackages(ctx context.Context, refusal error) (int, string, error) {
	// RunAsUser combines both streams. Only stdout contains package names. It is no
	// probe, because Homebrew may update itself first.
	code, out, err := h.Executor.RunAsUser(ctx, "root", "sh", "-c", "brew outdated --quiet 2>/dev/null")
	if code != 0 || err != nil {
		if ctx.Err() != nil {
			return 1, refusal.Error(), ctx.Err()
		}
		return 1, skipNotice(refusal) + "\nCould not list outdated Homebrew packages.", commandFailed("brew outdated", code, err)
	}
	args := []string{"upgrade", "--"}
	for name := range strings.FieldsSeq(out) {
		if !listsAlpamon(name) {
			args = append(args, name)
		}
	}
	out = ""
	if len(args) > 2 {
		code, out, err = h.Executor.RunAsUser(ctx, "root", "brew", args...)
	}
	return code, exclusionNotice(out, refusal), err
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
	if list, _, _ := packageHoldCommands(); list == nil {
		return nil
	}
	if state, err := updater.PackageHold(); err == nil && state == updater.NoPackageHold {
		return nil
	}
	unlock, err := updater.LockPackageHold()
	if err != nil {
		if !errors.Is(err, updater.ErrPackageHoldBusy) && h.holdAbsent(ctx) {
			return nil
		}
		return errors.Join(errHoldLock, err)
	}
	defer unlock()
	return h.releaseInterruptedHold(ctx)
}

// An invalid record says nothing about package manager state. Only a
// successful inventory can establish that no hold remains.
func (h *SystemHandler) holdAbsent(ctx context.Context) bool {
	list, _, _ := packageHoldCommands()
	if list == nil {
		return false
	}
	current, err := h.runHoldCommand(agentlease.Probe(ctx), list...)
	id, _ := alpamonHold(current)
	return err == nil && id == ""
}

// Recheck ownership under the lock. Another invocation may have finished.
func (h *SystemHandler) releaseInterruptedHold(ctx context.Context) error {
	state, err := updater.PackageHold()
	if err != nil {
		if !h.holdAbsent(ctx) {
			return errors.Join(errHoldState, err)
		}
		if err := recordHold(ctx)(updater.NoPackageHold); err != nil {
			return errors.Join(errHoldWrite, err)
		}
		return nil
	}
	if state == updater.NoPackageHold {
		return nil
	}
	list, _, release := packageHoldCommands()
	if list == nil {
		return errors.New("unsupported package manager")
	}
	return h.releasePackageHold(ctx, list, release, state, recordHold(ctx))
}

type holdRecorder func(updater.PackageHoldState) error

// recordHold saves the state for the command of ctx, which starts it.
func recordHold(ctx context.Context) holdRecorder {
	return func(state updater.PackageHoldState) error {
		if err := agentlease.Begin(ctx); err != nil {
			return err
		}
		return updater.SetPackageHold(state)
	}
}

func skipHoldRecord(updater.PackageHoldState) error { return nil }

func (h *SystemHandler) holdAlpamon(ctx context.Context, save holdRecorder) (func(context.Context) error, error) {
	list, hold, release := packageHoldCommands()
	if list == nil {
		return nil, errors.New("unsupported package manager")
	}
	if utils.PackageManager == utils.PkgBrew {
		installed, err := h.runHoldCommand(agentlease.Probe(ctx), "brew", "list", "--formula", "-1")
		if err != nil || !listsAlpamon(installed) {
			return nil, err
		}
	}
	before, err := h.runHoldCommand(agentlease.Probe(ctx), list...)
	if err != nil && ctx.Err() == nil {
		// Recheck ownership before taking a hold we intend to release.
		before, err = h.runHoldCommand(agentlease.Probe(ctx), list...)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// An existing administrator hold cannot be ruled out. Exclude the
		// package, but leave the hold in place for the operator.
		if _, holdErr := h.runHoldCommand(ctx, hold...); holdErr != nil {
			return nil, holdErr
		}
		return nil, errHoldUnconfirmed
	}
	held, scoped := alpamonHold(before)
	if held != "" {
		return nil, nil
	}
	recordErr := save(updater.HoldStarted)
	if recordErr != nil {
		save = skipHoldRecord
	}
	// After a failed command a newly visible hold may belong to an operator.
	if _, err := h.runHoldCommand(ctx, hold...); err != nil {
		if holdInterrupted(ctx, err) {
			return nil, err
		}
		clearErr := save(updater.NoPackageHold)
		if current, queryErr := h.runHoldCommand(agentlease.Probe(ctx), list...); queryErr == nil {
			if id, _ := alpamonHold(current); id != "" {
				return nil, errHoldUnconfirmed
			}
		}
		return nil, errors.Join(err, clearErr)
	}
	if err := save(updater.HoldConfirmed); err != nil {
		recordErr = err
	}
	if recordErr != nil {
		recordErr = errors.Join(errHoldWrite, recordErr)
	}
	return func(cleanup context.Context) error {
		if scoped {
			return h.releasePackageHold(cleanup, list, release, updater.HoldConfirmed, save)
		}
		return h.removePackageHold(cleanup, release, save)
	}, recordErr
}

func (h *SystemHandler) releasePackageHold(ctx context.Context, list, release []string, state updater.PackageHoldState, save holdRecorder) error {
	current, err := h.runHoldCommand(agentlease.Probe(ctx), list...)
	if err != nil {
		return err
	}
	id, _ := alpamonHold(current)
	if id == "" {
		// The last process may have exited after releasing the global hold.
		return save(updater.NoPackageHold)
	}
	if state != updater.HoldConfirmed {
		return errHoldUnconfirmed
	}
	// Removing by name can also remove repository-specific locks.
	release[len(release)-1] = id
	return h.removePackageHold(ctx, release, save)
}

func holdInterrupted(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (h *SystemHandler) removePackageHold(ctx context.Context, release []string, save holdRecorder) error {
	unlock, err := updater.LockPackageRelease()
	if err != nil {
		return err
	}
	defer unlock()
	// A crash after release must not authorize removing a later administrator hold.
	if err := save(updater.NoPackageHold); err != nil {
		return err
	}
	if _, err := h.runHoldCommand(ctx, release...); err != nil {
		// Retry a definite failure next time. An interrupted command may
		// have succeeded, so a later hold could belong to someone else.
		state := updater.HoldConfirmed
		if holdInterrupted(ctx, err) {
			state = updater.HoldStarted
		}
		return errors.Join(err, save(state))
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
