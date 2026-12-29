package register

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

func prepareTokenPrompt(io.Writer) (string, string) {
	return "", ""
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
