//go:build !linux

package planstep

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

var (
	processEpoch      [16]byte
	processStart      = time.Now()
	processEpochError error
)

func init() {
	_, processEpochError = rand.Read(processEpoch[:])
}

func bootClock() (string, time.Duration, error) {
	return hex.EncodeToString(processEpoch[:]), time.Since(processStart), processEpochError
}
