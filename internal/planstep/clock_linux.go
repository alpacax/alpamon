//go:build linux

package planstep

import (
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func bootClock() (string, time.Duration, error) {
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", 0, err
	}
	var elapsed unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &elapsed); err != nil {
		return "", 0, err
	}
	return strings.TrimSpace(string(id)), time.Duration(elapsed.Nano()), nil
}
