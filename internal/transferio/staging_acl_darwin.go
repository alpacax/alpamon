package transferio

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"github.com/ebitengine/purego"
)

const extendedACL = 0x100

type fileACLFunctions struct {
	get, entry, set uintptr
	tag             func(uintptr, *int32) int32
	free            func(uintptr) int32
}

var fileACL = sync.OnceValues(func() (fileACLFunctions, error) {
	var functions fileACLFunctions
	lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return functions, err
	}
	for _, symbol := range []struct {
		name   string
		target *uintptr
	}{{"acl_get_fd_np", &functions.get}, {"acl_get_entry", &functions.entry}, {"acl_set_fd_np", &functions.set}} {
		*symbol.target, err = purego.Dlsym(lib, symbol.name)
		if err != nil {
			return functions, errors.Join(err, purego.Dlclose(lib))
		}
	}
	purego.RegisterLibFunc(&functions.tag, lib, "acl_get_tag_type")
	purego.RegisterLibFunc(&functions.free, lib, "acl_free")
	return functions, nil
})

func (f fileACLFunctions) getACL(file *os.File) (uintptr, error) {
	acl, _, rawErrno := purego.SyscallN(f.get, file.Fd(), extendedACL)
	if acl != 0 {
		return acl, nil
	}
	errno := syscall.Errno(uint32(rawErrno))
	if errno == syscall.ENOENT || errno == syscall.ENOTSUP {
		return 0, nil
	}
	return 0, fmt.Errorf("read extended ACL on %s: %w", file.Name(), errno)
}

// An inherited allow entry can grant access even with mode 0600. Refuse to
// write the body when the staging file has such an entry.
func checkStagingACL(file *os.File) error {
	f, err := fileACL()
	if err != nil {
		return err
	}
	acl, err := f.getACL(file)
	if err != nil || acl == 0 {
		return err
	}
	defer f.free(acl)
	const firstEntry, nextEntry, deny = 0, ^uintptr(0), 2
	for index := uintptr(firstEntry); ; index = nextEntry {
		var entry uintptr
		result, _, rawErrno := purego.SyscallN(f.entry, acl, index, uintptr(unsafe.Pointer(&entry)))
		if int32(result) != 0 {
			errno := syscall.Errno(uint32(rawErrno))
			if errno == syscall.EINVAL {
				return nil // A kernel ACL has no more entries.
			}
			return fmt.Errorf("read extended ACL entry: %w", errno)
		}
		var tag int32
		if f.tag(entry, &tag) != 0 || tag != deny {
			return errors.New("temporary file inherited an ACL that may grant access")
		}
	}
}

func copyDestinationACL(temporary, existing *os.File) error {
	f, err := fileACL()
	if err != nil {
		return err
	}
	acl, err := f.getACL(existing)
	if err != nil || acl == 0 {
		return err
	}
	defer f.free(acl)
	result, _, rawErrno := purego.SyscallN(f.set, temporary.Fd(), acl, extendedACL)
	if int32(result) != 0 {
		return syscall.Errno(uint32(rawErrno))
	}
	return nil
}
