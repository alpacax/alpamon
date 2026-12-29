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
	const inputLimit = maxTokenBytes + 8
	data, err := io.ReadAll(io.LimitReader(in, inputLimit+1))
	if err != nil {
		return "", errors.New("cannot read registration token from standard input")
	}
	if len(data) > inputLimit {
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
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(interrupt)
	finished := make(chan struct{})
	restored := make(chan error)
	go func() {
		select {
		case sig := <-interrupt:
			_ = term.Restore(fd, state)
			_ = flushTokenInput(fd)
			os.Exit(128 + int(sig.(syscall.Signal)))
		case <-finished:
			restored <- errors.Join(flushTokenInput(fd), term.Restore(fd, state))
		}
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
	if _, err := fmt.Fprint(out, "Registration token: "); err != nil {
		return nil, errors.New("cannot display registration token prompt")
	}
	data, err = readTokenPassword(file)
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
