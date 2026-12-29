package register

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

func startTokenPrompt(file *os.File, out io.Writer) (read func() (string, error), restore func() error, err error) {
	fd := int(file.Fd())
	handle := windows.Handle(fd)
	var mode uint32
	if windows.GetConsoleMode(handle, &mode) != nil {
		return nil, nil, errors.New("cannot read terminal settings")
	}
	if windows.SetConsoleMode(handle, mode&^windows.ENABLE_ECHO_INPUT) != nil {
		return nil, nil, errors.New("cannot hide registration token input")
	}
	read = func() (string, error) {
		if _, err := fmt.Fprint(out, "Registration token: "); err != nil {
			return "", errors.New("cannot display registration token prompt")
		}
		for {
			data, err := term.ReadPassword(fd)
			if err != nil {
				return "", terminalReadError(err)
			}
			if strings.Trim(string(data), " \t\r\n") != "" {
				return validateRegistrationToken(string(data))
			}
		}
	}
	restore = func() error {
		err := windows.SetConsoleMode(handle, mode)
		_, writeErr := fmt.Fprintln(out)
		return errors.Join(err, writeErr)
	}
	return read, restore, nil
}

func flushTokenInput(fd int) error {
	return windows.FlushConsoleInputBuffer(windows.Handle(fd))
}
