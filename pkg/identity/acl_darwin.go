package identity

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

const (
	aclTypeExtended = 0x100
	aclFirstEntry   = 0
	aclNextEntry    = -1
	aclAllow        = 1
	aclDeny         = 2
	// File and directory mutation permissions from sys/acl.h.
	aclMutation = 1<<2 | 1<<4 | 1<<5 | 1<<6 | 1<<8 | 1<<10 | 1<<12 | 1<<13
)

var darwinACL = sync.OnceValues(loadDarwinACL)

type darwinACLFunctions struct {
	get   func(int32, int32) uintptr
	free  func(uintptr) int32
	entry func(uintptr, int32, *uintptr) int32
	tag   func(uintptr, *int32) int32
	mask  func(uintptr, *uint64) int32
	errno func() *int32
}

func loadDarwinACL() (darwinACLFunctions, error) {
	var functions darwinACLFunctions
	lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return functions, err
	}
	for _, symbol := range []struct {
		name   string
		target any
	}{
		{"acl_get_fd_np", &functions.get},
		{"acl_free", &functions.free},
		{"acl_get_entry", &functions.entry},
		{"acl_get_tag_type", &functions.tag},
		{"acl_get_permset_mask_np", &functions.mask},
		{"__error", &functions.errno},
	} {
		addr, err := purego.Dlsym(lib, symbol.name)
		if err != nil {
			return darwinACLFunctions{}, errors.Join(err, purego.Dlclose(lib))
		}
		purego.RegisterFunc(symbol.target, addr)
	}
	return functions, nil
}

func checkUnixACL(file *os.File) error {
	return checkDarwinACL(file, ^uint64(0))
}

func checkAncestorACL(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	return errors.Join(checkDarwinACL(file, aclMutation), file.Close())
}

func checkDarwinACL(file *os.File, forbidden uint64) (err error) {
	f, err := darwinACL()
	if err != nil {
		return fmt.Errorf("load extended ACL functions: %w", err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	errno := f.errno()
	*errno = 0
	acl := f.get(int32(file.Fd()), aclTypeExtended)
	if acl == 0 {
		// On a valid open descriptor, ENOENT denotes an absent extended ACL.
		if syscall.Errno(*errno) == syscall.ENOENT {
			return nil
		}
		return fmt.Errorf("read extended ACL (errno %d)", *errno)
	}
	defer func() {
		if f.free(acl) != 0 {
			err = errors.Join(err, errors.New("release extended ACL"))
		}
	}()
	for index := int32(aclFirstEntry); ; index = aclNextEntry {
		var entry uintptr
		*errno = 0
		if f.entry(acl, index, &entry) != 0 {
			if syscall.Errno(*errno) == syscall.EINVAL {
				return nil // A valid ACL returned by the kernel has no more entries.
			}
			return fmt.Errorf("read extended ACL entry (errno %d)", *errno)
		}
		var tag int32
		if f.tag(entry, &tag) != 0 {
			return errors.New("read extended ACL entry type")
		}
		switch tag {
		case aclDeny:
			continue
		case aclAllow:
			var mask uint64
			if f.mask(entry, &mask) != 0 {
				return errors.New("read extended ACL permissions")
			}
			if mask&forbidden != 0 {
				return errors.New("unsafe extended ACL on installation store path")
			}
		default:
			return errors.New("unknown extended ACL entry type")
		}
	}
}
