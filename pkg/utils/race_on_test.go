//go:build race

package utils

// sync.Pool drops a random share of what it is given under the race detector,
// so allocation counts vary from run to run.
const raceEnabled = true
