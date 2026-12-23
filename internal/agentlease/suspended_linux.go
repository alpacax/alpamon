package agentlease

import (
	"time"

	"golang.org/x/sys/unix"
)

// suspendedSinceBoot compares the clock that Go measures with, which stands still
// while the machine is suspended, with the one that does not.
func suspendedSinceBoot() time.Duration {
	var running, boot unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &running) != nil || unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) != nil {
		return 0
	}
	return time.Duration(boot.Nano() - running.Nano())
}
