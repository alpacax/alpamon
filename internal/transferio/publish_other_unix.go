//go:build !linux && !darwin && !windows

package transferio

import "golang.org/x/sys/unix"

func renameNoReplace(_ int, _, _ string) error { return unix.ENOSYS }
