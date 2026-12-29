//go:build !windows

package register

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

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
	// Linux canonical input can truncate a line to 4095 bytes before Enter.
	if runtime.GOOS == "linux" && len(rest)+1 >= 4095 {
		return nil, unix.EOVERFLOW
	}
	return append(first[:], rest...), err
}
