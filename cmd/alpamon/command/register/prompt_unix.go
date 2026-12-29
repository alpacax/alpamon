//go:build !windows

package register

import (
	"os"
	"os/signal"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func ignoreTokenSuspend() func() {
	signal.Ignore(unix.SIGTSTP)
	return func() { signal.Reset(unix.SIGTSTP) }
}

func disableTokenEcho(fd int) error {
	mode, err := unix.IoctlGetTermios(fd, getTermios)
	if err != nil {
		return err
	}
	mode.Lflag &^= unix.ECHO | unix.ECHONL
	mode.Lflag |= unix.ICANON | unix.ISIG
	mode.Iflag |= unix.ICRNL
	return unix.IoctlSetTermios(fd, setTermios, mode)
}

func readTokenPassword(file *os.File) ([]byte, error) {
	// os.File reports an empty Ctrl-D as EOF. ReadPassword retries the zero-byte read.
	var first [1]byte
	if _, err := file.Read(first[:]); err != nil || first[0] == '\n' {
		return nil, err
	}
	rest, err := term.ReadPassword(int(file.Fd()))
	// The canonical line limit includes the newline.
	if len(first)+len(rest)+1 >= terminalLineLimit {
		return nil, unix.EOVERFLOW
	}
	return append(first[:], rest...), err
}
