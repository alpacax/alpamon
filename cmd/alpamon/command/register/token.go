package register

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

const maxTokenBytes = 4096
const tokenInputLimit = maxTokenBytes + 8

func readRegistrationToken(in io.Reader, out io.Writer) (string, error) {
	if file, ok := in.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		data, err := promptRegistrationToken(file, out)
		if err != nil {
			return "", err
		}
		return validateRegistrationToken(data)
	}

	wait := time.AfterFunc(time.Second, func() {
		_, _ = fmt.Fprintln(out, "Waiting for the registration token on standard input (one line, then end of input).")
	})
	defer wait.Stop()
	data, err := io.ReadAll(io.LimitReader(in, tokenInputLimit+1))
	if err != nil {
		return "", errors.New("cannot read registration token from standard input")
	}
	if len(data) > tokenInputLimit {
		return "", fmt.Errorf("registration token input is too long (maximum token size %d bytes)", maxTokenBytes)
	}
	return validateRegistrationToken(data)
}

func validateRegistrationToken(data []byte) (string, error) {
	token := strings.Trim(string(data), " \t\r\n")
	switch {
	case token == "":
		return "", errors.New("registration token is empty")
	case len(token) > maxTokenBytes:
		return "", fmt.Errorf("registration token exceeds %d bytes", maxTokenBytes)
	}
	for i := range len(token) {
		if token[i] == '\r' || token[i] == '\n' {
			return "", errors.New("registration token must be one line")
		}
		if token[i] < 0x21 || token[i] > 0x7e {
			return "", errors.New("registration token contains invalid characters (check the file encoding)")
		}
	}
	return token, nil
}

func promptRegistrationToken(file *os.File, out io.Writer) (data []byte, err error) {
	fd := int(file.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return nil, errors.New("cannot read terminal settings")
	}
	enablePaste, disablePaste := prepareTokenPrompt(out)
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	finished := make(chan struct{})
	restored := make(chan error)
	go func() {
		var sig os.Signal
		select {
		case sig = <-interrupt:
		case <-finished:
		}
		const flushInterval = 50 * time.Millisecond
		var cleanupErr error
		for range 4 {
			time.Sleep(flushInterval)
			cleanupErr = errors.Join(cleanupErr, flushTokenInput(fd))
		}
		if disablePaste != "" {
			_, writeErr := io.WriteString(out, disablePaste)
			cleanupErr = errors.Join(cleanupErr, writeErr)
		}
		cleanupErr = errors.Join(cleanupErr, term.Restore(fd, state))
		signal.Stop(interrupt)
		if sig == nil {
			select {
			case sig = <-interrupt:
			default:
			}
		}
		if sig != nil {
			os.Exit(128 + int(sig.(syscall.Signal)))
		}
		restored <- cleanupErr
	}()
	defer func() {
		close(finished)
		if <-restored != nil {
			data, err = nil, errors.New("cannot clear input or restore terminal settings")
		}
		if _, writeErr := fmt.Fprintln(out); err == nil && writeErr != nil {
			data, err = nil, errors.New("cannot finish registration token prompt")
		}
	}()

	if disableTokenEcho(fd) != nil {
		return nil, errors.New("cannot hide registration token input")
	}
	if _, err := fmt.Fprint(out, enablePaste, "Registration token: "); err != nil {
		return nil, errors.New("cannot display registration token prompt")
	}
	for {
		data, err = readTokenPassword(file)
		if err != nil || strings.Trim(string(data), " \t\r\n") != "" {
			break
		}
	}
	if errors.Is(err, io.EOF) {
		return nil, errors.New("registration canceled")
	}
	if errors.Is(err, syscall.EOVERFLOW) {
		return nil, errors.New("registration token reaches the terminal line limit. Use a pipe or file")
	}
	if err != nil {
		return nil, errors.New("cannot read registration token from terminal")
	}
	return data, nil
}
