package register

import (
	"os"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

func ignoreTokenSuspend() func() {
	return func() {}
}

func disableTokenEcho(fd int) error {
	var mode uint32
	if err := windows.GetConsoleMode(windows.Handle(fd), &mode); err != nil {
		return err
	}
	return windows.SetConsoleMode(windows.Handle(fd), mode&^windows.ENABLE_ECHO_INPUT)
}

func readTokenPassword(file *os.File) ([]byte, error) {
	return term.ReadPassword(int(file.Fd()))
}

func flushTokenInput(fd int) error {
	return windows.FlushConsoleInputBuffer(windows.Handle(fd))
}
