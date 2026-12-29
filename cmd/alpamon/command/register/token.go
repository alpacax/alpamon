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
		return promptRegistrationToken(file, out)
	}

	wait := time.AfterFunc(time.Second, func() {
		_, _ = fmt.Fprintln(out, "Waiting for the registration token on standard input (one line, then end of input).")
	})
	defer wait.Stop()
	const tokenInputLimit = maxTokenBytes + 8
	data, err := io.ReadAll(io.LimitReader(in, tokenInputLimit+1))
	if err != nil {
		return "", errors.New("cannot read registration token from standard input")
	}
	if len(data) > tokenInputLimit {
		return "", fmt.Errorf("registration token input is too long (maximum token size %d bytes)", maxTokenBytes)
	}
	return validateRegistrationToken(string(data))
}

func validateRegistrationToken(data string) (string, error) {
	token := strings.Trim(data, " \t\r\n")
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

func promptRegistrationToken(file *os.File, out io.Writer) (token string, err error) {
	fd := int(file.Fd())
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	read, restore, err := startTokenPrompt(file, out)
	if err != nil {
		signal.Stop(interrupt)
		return "", err
	}
	finished := make(chan struct{})
	restored := make(chan error)
	go func() {
		var sig os.Signal
		select {
		case sig = <-interrupt:
		case <-finished:
		}
		var cleanupErr error
		for range 4 {
			time.Sleep(50 * time.Millisecond)
			cleanupErr = errors.Join(cleanupErr, flushTokenInput(fd))
		}
		cleanupErr = errors.Join(cleanupErr, restore())
		signal.Stop(interrupt)
		select {
		case sig = <-interrupt:
		default:
		}
		if sig != nil {
			os.Exit(128 + int(sig.(syscall.Signal)))
		}
		restored <- cleanupErr
	}()
	defer func() {
		close(finished)
		if <-restored != nil {
			token, err = "", errors.New("cannot clear input or restore terminal settings")
		}
	}()

	return read()
}

func terminalReadError(err error) error {
	if errors.Is(err, io.EOF) {
		return errors.New("registration canceled")
	}
	return errors.New("cannot read registration token from terminal")
}
