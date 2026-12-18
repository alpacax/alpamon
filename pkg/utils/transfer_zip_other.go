//go:build !darwin

package utils

import "runtime"

func zipVolumeNames(string) zipNamePolicy {
	return zipNamePolicy{foldCase: runtime.GOOS == "windows"}
}
