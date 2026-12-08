package transferio

import (
	"io"
	"os"
	"time"
)

const (
	// WorkerProgressEnv marks an archive or extract child with a progress pipe on fd 3.
	WorkerProgressEnv = "ALPAMON_WORKER_PROGRESS"

	heartbeatBytes    = 1 << 20
	heartbeatInterval = time.Second
)

// WorkerProgress sends single-byte heartbeats on fd 3. It reports the first
// bytes promptly, then batches them by size or time. A zero count flushes
// pending progress at an entry boundary. Standalone invocations have no pipe.
func WorkerProgress() func(int) {
	if os.Getenv(WorkerProgressEnv) != "1" {
		return nil
	}
	// The worker exits when its subcommand finishes, closing the descriptor.
	return workerProgress(os.NewFile(3, "transfer progress"))
}

func workerProgress(dst io.Writer) func(int) {
	var pending int
	var last time.Time
	pulse := []byte{1}
	return func(n int) {
		pending += n
		if pending == 0 {
			return
		}
		now := time.Now()
		if n != 0 && pending < heartbeatBytes && now.Sub(last) < heartbeatInterval {
			return
		}
		_, _ = dst.Write(pulse)
		last = now
		pending = 0
	}
}
