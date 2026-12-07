package transferio

import (
	"errors"
	"sync"
	"syscall"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// Use the descriptor-relative form of renamex_np to keep the selected parent pinned.
var renameExclusive = sync.OnceValues(func() (uintptr, error) {
	lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return 0, err
	}
	symbol, err := purego.Dlsym(lib, "renameatx_np")
	if err != nil {
		return 0, errors.Join(err, purego.Dlclose(lib))
	}
	return symbol, nil
})

func renameNoReplace(dir int, old, new string) error {
	rename, err := renameExclusive()
	if err != nil {
		return err
	}
	from, err := unix.BytePtrFromString(old)
	if err != nil {
		return err
	}
	to, err := unix.BytePtrFromString(new)
	if err != nil {
		return err
	}
	result, _, errno := purego.SyscallN(rename, uintptr(dir), uintptr(unsafe.Pointer(from)), uintptr(dir), uintptr(unsafe.Pointer(to)), unix.RENAME_EXCL)
	if int32(result) != 0 {
		return syscall.Errno(uint32(errno))
	}
	return nil
}
