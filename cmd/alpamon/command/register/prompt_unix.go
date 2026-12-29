//go:build !windows

package register

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

type tokenReader struct {
	*os.File
	count uint64
}

func (r *tokenReader) Read(b []byte) (int, error) {
	n, err := r.File.Read(b)
	if bytes.IndexByte(b[:n], 3) >= 0 {
		return 0, io.EOF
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
		case multiple:
			return "", errors.New("registration token must be one line")
		case token != "":
			return validateRegistrationToken(token)
		}
	}
}
