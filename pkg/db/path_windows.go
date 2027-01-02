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
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		identity, err := os.Lstat(filepath.Join(dir, "identity"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if identity != nil && !identity.IsDir() {
			return "", fmt.Errorf("expected an identity directory beside %s", path)
		}
		if info == nil {
			if identity != nil {
				return "", fmt.Errorf("identity directory remains but its database %s is missing", path)
			}
			continue
		}
		// An interrupted first start can leave an empty data database.
		if !info.Mode().IsRegular() || info.Size() == 0 && (dir != utils.DataDir() || identity != nil) {
			return "", fmt.Errorf("expected a nonempty database file at %s", path)
		}
		return path, nil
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
