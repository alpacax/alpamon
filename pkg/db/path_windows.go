package db

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/alpacax/alpamon/v2/pkg/utils"
)

// InstallationPath selects the same database for registration and startup.
// An empty path means only registration may create the missing data directory.
func InstallationPath(workingDir, marker string) (string, error) {
	data := filepath.Join(utils.DataDir(), dbFileName)
	for _, path := range []string{data, filepath.Join(utils.DataDir(), "identity")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return data, err
		}
	}

	// An earlier pinned upgrade may have created data only to hold the marker.
	working := filepath.Join(workingDir, dbFileName)
	info, err := os.Lstat(working)
	if err == nil {
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return "", fmt.Errorf("expected a nonempty database file at %s", working)
		}
		return working, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if _, err := os.Lstat(filepath.Join(workingDir, "identity")); err == nil {
		return "", fmt.Errorf("identity directory remains but its database %s is missing", working)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		return "", utils.FolderError(utils.ConfigDir())
	}
	_, err = os.Lstat(utils.DataDir())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return data, err
}
