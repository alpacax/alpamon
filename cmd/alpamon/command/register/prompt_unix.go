//go:build !windows

package register

import (
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

type tokenReader struct {
	*os.File
	count   uint64
	invalid bool
}

func (r *tokenReader) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, io.ErrShortBuffer
	}
	n, err := r.File.Read(b)
	for i, c := range b[:n] {
		if c == 0x03 || c == 0x04 {
			return 0, io.EOF
		}
		if c >= 0x80 {
			b[i] = '?'
			r.invalid = true
		}
	}
	// Count edits and paste markers before the terminal consumes them.
	r.count += uint64(n)
	return n, err
}

func startTokenPrompt(file *os.File, _ io.Writer) (read func() (string, error), restore func() error, err error) {
	fd := int(file.Fd())
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE == unix.O_RDONLY {
		return nil, nil, errors.New("cannot write to the input terminal. Use a pipe or file")
	}
	state, err := term.MakeRaw(fd)
	if err != nil {
		return nil, nil, errors.New("cannot hide registration token input")
	}
	reader := &tokenReader{File: file}
	tty := term.NewTerminal(reader, "")
	tty.SetBracketedPasteMode(true)
	read = func() (string, error) { return reader.readPassword(tty) }
	restore = func() error {
		tty.SetBracketedPasteMode(false)
		return term.Restore(fd, state)
	}
	return read, restore, nil
}

func (r *tokenReader) readPassword(tty *term.Terminal) (string, error) {
	var token string
	var multiple bool
	prompt := "Registration token: "
	for {
		line, err := tty.ReadPassword(prompt)
		if err != nil && err != term.ErrPasteIndicator {
			return "", terminalReadError(err)
		}
		if strings.Trim(line, " \t\r\n") != "" {
			multiple = token != ""
			if !multiple {
				token = line
			}
		}
		if err == term.ErrPasteIndicator {
			prompt = ""
			continue
		}
		switch {
		case r.count > maxTokenBytes:
			return "", errors.New("registration token input is too long. Use a pipe or file")
		case r.invalid:
			return "", errors.New("registration token contains invalid characters")
		case multiple:
			return "", errors.New("registration token must be one line")
		case token != "":
			return validateRegistrationToken(token)
		}
	}
}
