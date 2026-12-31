package transferio

import "time"

// DamageWarning opens the error of a write that failed after it had begun to
// replace the content of an existing file.
const DamageWarning = "the existing file may be damaged"

const (
	syncHeartbeat = 5 * time.Second
	// maxSilentSync is how long one sync may take before it counts as stalled.
	maxSilentSync = 10 * time.Minute
)

// SyncWithProgress runs sync, which can take minutes for a large file and
// tells nothing meanwhile, and reports progress for as long as that is plausible.
func SyncWithProgress(sync func() error, progress func(int)) error {
	if progress == nil {
		return sync()
	}
	done := make(chan error, 1)
	go func() { done <- sync() }()
	ticker := time.NewTicker(syncHeartbeat)
	defer ticker.Stop()
	start := time.Now()
	for {
		select {
		case err := <-done:
			return err
		case <-ticker.C:
			if time.Since(start) < maxSilentSync {
				progress(1)
			}
		}
	}
}
