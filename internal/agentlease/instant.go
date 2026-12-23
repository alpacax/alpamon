package agentlease

import "time"

// Instant is a point in time for a deadline that keeps running while the machine
// is suspended. An ordinary time.Time stands still then on most systems.
type Instant struct {
	running   time.Time     // read by its monotonic clock
	wall      time.Time     // has no monotonic clock
	suspended time.Duration // the time suspended since boot, as far as the system tells
}

// suspended returns how long the machine was suspended since it booted. Tests replace it.
var suspended = suspendedSinceBoot

// Now returns the current instant.
func Now() Instant {
	now := time.Now()
	return Instant{running: now, wall: now.Round(0), suspended: suspended()}
}

// Add returns the instant d later.
func (i Instant) Add(d time.Duration) Instant {
	i.running, i.wall = i.running.Add(d), i.wall.Add(d)
	return i
}

// Until returns the time left before i. It takes the shorter answer when the
// clocks disagree, so a wall clock that was set ahead only ends a deadline early.
func (i Instant) Until() time.Duration {
	now := Now()
	return min(i.running.Sub(now.running)-(now.suspended-i.suspended), i.wall.Sub(now.wall))
}

// Passed reports whether i has come.
func (i Instant) Passed() bool { return i.Until() <= 0 }

// Earlier returns the one of the two that comes first.
func Earlier(a, b Instant) Instant {
	if a.Until() < b.Until() {
		return a
	}
	return b
}
