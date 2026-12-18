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
		// Serialize the hold, transaction and release so concurrent updates
		// cannot release each other's holds.
		if !updater.AcquireUpgradeLatch() {
			return 1, refusal.Error() + "\nUpgrade already in progress.", refusal
		}
		defer updater.ReleaseSelfUpdateLatch()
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
					output += "\nCould not release the temporary Alpamon package hold."
				}
			}()
		}
		if holdErr != nil {
			return 1, refusal.Error() + "\nCould not exclude Alpamon from the system update.", holdErr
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

// holdAlpamon leaves existing holds in place. Run the returned cleanup
// even on error, since the package manager can finish during cancellation.
func (h *SystemHandler) holdAlpamon(ctx context.Context) (func(context.Context) error, error) {
	var list, hold, release []string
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
		installed, err := h.runHoldCommand(ctx, "brew", "list", "--formula", "-1")
		if err != nil || !listsAlpamon(installed) {
			return nil, err
		}
		list = []string{"brew", "list", "--pinned"}
		hold = []string{"brew", "pin", "alpamon"}
		release = []string{"brew", "unpin", "alpamon"}
	default:
		return nil, errors.New("unsupported package manager")
	}
	before, err := h.runHoldCommand(ctx, list...)
	if err != nil {
		return nil, err
	}
	held, scoped := alpamonHold(before)
	if held != "" {
		return nil, nil
	}
	_, holdErr := h.runHoldCommand(ctx, hold...)
	return func(cleanup context.Context) error {
		if scoped || holdErr != nil {
			current, err := h.runHoldCommand(cleanup, list...)
			if err != nil {
				return err
			}
			id, _ := alpamonHold(current)
			if id == "" {
				if scoped && holdErr == nil {
					return errors.New("cannot identify the temporary zypper lock")
				}
				return nil
			}
			// Removing by name can also remove repository-specific locks.
			release[len(release)-1] = id
		}
		_, err := h.runHoldCommand(cleanup, release...)
		return err
	}, holdErr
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
