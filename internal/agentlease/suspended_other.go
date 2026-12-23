//go:build !linux

package agentlease

import "time"

// suspendedSinceBoot leaves a suspended machine to the wall clock.
func suspendedSinceBoot() time.Duration { return 0 }
