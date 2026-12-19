//go:build !linux

package planstep

import "time"

func bootClock() (string, time.Duration, error) { return processClock() }
