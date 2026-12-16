//go:build !darwin

package utils

import "runtime"

func zipNamesFoldCase(string) bool { return runtime.GOOS == "windows" }
