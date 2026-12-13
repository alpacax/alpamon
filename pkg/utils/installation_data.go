package utils

import (
	"os"
	"path/filepath"
)

// InstallationDataDir resolves the system data directory or the existing
// working-directory fallback.
func InstallationDataDir() (string, error) {
	dir := DataDir()
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		dir = "."
	}
	return filepath.Abs(dir)
}
