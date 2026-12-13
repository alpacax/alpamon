//go:build !linux

package utils

import "os"

// SelfExecPath returns the path a child uses to re-execute the running agent.
func SelfExecPath() (string, error) {
	return os.Executable()
}
