package register

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var peekNamedPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("PeekNamedPipe")

func pipeInputReady(file *os.File) (bool, error) {
	var available uint32
	ok, _, err := peekNamedPipe.Call(file.Fd(), 0, 0, 0, uintptr(unsafe.Pointer(&available)), 0)
	if ok == 0 && err != windows.ERROR_BROKEN_PIPE {
		return false, err
	}
	return available > 0, nil
}
