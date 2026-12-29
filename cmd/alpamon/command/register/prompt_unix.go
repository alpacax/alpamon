//go:build !windows

package register

import (
	"bytes"
	"io"
	"os"
	"os/signal"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func prepareTokenPrompt(out io.Writer) (string, string) {
	signal.Ignore(unix.SIGTSTP)
	if tty, ok := out.(*os.File); ok && term.IsTerminal(int(tty.Fd())) {
		return "\x1b[?2004h", "\x1b[?2004l"
	}
	return "", ""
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
	line, err := readTokenLine(file)
	data, paste := bytes.CutPrefix(line, []byte("\x1b[200~"))
	if !paste {
		return line, err
	}
	end := []byte("\x1b[201~")
	for err == nil && len(data) <= tokenInputLimit && !bytes.Contains(line, end) {
		line, err = readTokenLine(file)
		data = append(append(data, '\n'), line...)
	}
	data = bytes.TrimSuffix(data, end)
	if len(data) > tokenInputLimit {
		return nil, unix.EOVERFLOW
	}
	return data, err
}

func readTokenLine(file *os.File) ([]byte, error) {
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
