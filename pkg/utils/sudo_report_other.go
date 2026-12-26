//go:build !linux

package utils

func GetSudoReport() *SudoReport {
	return nil
}

func invalidateSudoCache() {}
