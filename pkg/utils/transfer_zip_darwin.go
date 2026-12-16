package utils

import "golang.org/x/sys/unix"

// Query the destination volume, since macOS supports both naming policies.
func zipNamesFoldCase(dir string) bool {
	const pcCaseSensitive = 11 // _PC_CASE_SENSITIVE in Darwin's sys/unistd.h
	sensitive, err := unix.Pathconf(dir, pcCaseSensitive)
	return err == nil && sensitive == 0
}
