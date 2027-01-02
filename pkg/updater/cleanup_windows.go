package updater

import (
	"os"

	"github.com/rs/zerolog/log"
)

// CleanupStaleOld removes programs left by an update or a rollback.
func CleanupStaleOld() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	for _, path := range []string{exe + ".old", exe + failedSuffix} {
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			if err := os.Remove(path); err != nil {
				log.Debug().Err(err).Str("path", path).Msg("Could not remove the previous program.")
			}
		}
	}
}
