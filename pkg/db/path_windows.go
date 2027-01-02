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
	// A pinned upgrade may have created data only to hold the marker.
	for _, dir := range []string{utils.DataDir(), workingDir} {
		path := filepath.Join(dir, dbFileName)
		info, err := os.Lstat(path)
		if err == nil {
			if dir == utils.DataDir() && info.Mode().IsRegular() && info.Size() == 0 {
				// A first start can stop before SQLite writes its header.
				if _, err := os.Lstat(filepath.Join(dir, "identity")); errors.Is(err, os.ErrNotExist) {
					return path, nil
				}
			}
			if !info.Mode().IsRegular() || info.Size() == 0 {
				return "", fmt.Errorf("expected a nonempty database file at %s", path)
			}
			return path, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if _, err := os.Lstat(filepath.Join(dir, "identity")); err == nil {
			return "", fmt.Errorf("identity directory remains but its database %s is missing", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		return "", utils.FolderError(utils.ConfigDir())
	}
	_, err := os.Lstat(utils.DataDir())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return filepath.Join(utils.DataDir(), dbFileName), err
}
