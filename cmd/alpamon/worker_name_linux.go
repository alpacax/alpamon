package main

import (
	"os"
	"unsafe"

	"github.com/alpacax/alpamon/v2/pkg/utils"
	"golang.org/x/sys/unix"
)

func init() {
	executable, err := utils.SelfExecPath()
	if err != nil || len(os.Args) < 2 || os.Args[0] != executable {
		return
	}
	switch os.Args[1] {
	case "archive", "extract", "file-entrypoint", "ftp", "tunnel-daemon":
		// The kernel names a /proc/self/exe child "exe". Go runs init on
		// the initial OS thread, so this sets the process leader's comm.
		const comm = "alpamon\x00"
		_ = unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(unsafe.StringData(comm))), 0, 0, 0)
	}
}
