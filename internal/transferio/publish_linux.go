package transferio

import "golang.org/x/sys/unix"

func renameNoReplace(dir int, old, new string) error {
	return unix.Renameat2(dir, old, dir, new, unix.RENAME_NOREPLACE)
}
