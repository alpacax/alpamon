//go:build !windows

package updater

import "context"

// ensureSelfRestartable is a no-op on Unix. restartAgent execs in place,
// so no external restarter is needed.
func ensureSelfRestartable(context.Context) error { return nil }
