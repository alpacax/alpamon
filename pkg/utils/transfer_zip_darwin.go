package utils

import "golang.org/x/sys/unix"

// Case sensitivity is a volume option independent of normalization.
func zipVolumeNames(dir string) zipNamePolicy {
	const pcCaseSensitive = 11 // _PC_CASE_SENSITIVE in Darwin's sys/unistd.h
	sensitive, err := unix.Pathconf(dir, pcCaseSensitive)
	names := zipNamePolicy{foldCase: err == nil && sensitive == 0}
	var stat unix.Statfs_t
	if unix.Statfs(dir, &stat) == nil {
		switch unix.ByteSliceToString(stat.Fstypename[:]) {
		case "apfs", "hfs":
			names.normalize = true
		}
	}
	return names
}
