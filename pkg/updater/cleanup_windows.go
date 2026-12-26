package updater

import (
	"context"
	"os"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/rs/zerolog/log"
)

// CleanupStaleOld removes the ".old" copy of the current executable
// left behind by a previous self-update. Windows cannot delete a
// running .exe, so the updater renames the running binary aside and
// relies on the next startup (or reboot) to clean it up.
//
// Safe to call unconditionally at startup; no-op when the file is
// absent.
func CleanupStaleOld() {
	_ = cleanupStaleOld(context.Background())
}

// cleanupStaleOld is CleanupStaleOld for the command of ctx. It fails only when the
// command may no longer start.
func cleanupStaleOld(ctx context.Context) error {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	oldPath := exe + ".old"
	info, err := os.Stat(oldPath)
	if err != nil {
		return nil
	}
	if info.IsDir() {
		return nil
	}
	if err := agentlease.Begin(ctx); err != nil {
		return err
	}
	if err := os.Remove(oldPath); err != nil {
		log.Debug().Err(err).Str("path", oldPath).
			Msg("Could not remove stale .old binary; reboot will clear it.")
		return nil
	}
	log.Debug().Str("path", oldPath).Msg("Removed stale .old binary.")
	return nil
}
