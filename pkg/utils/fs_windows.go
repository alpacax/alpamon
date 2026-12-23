package utils

import (
	"fmt"
	"os"
)

// SyncDirectory does nothing, because Windows cannot sync a directory. Only a
// rename with MOVEFILE_WRITE_THROUGH is sure to be on disk.
func SyncDirectory(string) error { return nil }

func GetFileInfo(info os.FileInfo, path string) (permString, permOctal, owner, group string, err error) {
	permString = FormatPermissions(info.Mode())
	permOctal = fmt.Sprintf("%o", info.Mode().Perm())
	// Windows does not support Unix UID/GID ownership.
	return permString, permOctal, "", "", nil
}
