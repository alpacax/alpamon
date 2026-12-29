package register

import (
	"bufio"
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

func readRegistrationToken(in io.Reader, out io.Writer) (token string, err error) {
	file, ok := in.(*os.File)
	interactive := ok && term.IsTerminal(int(file.Fd()))
	if interactive {
		fd := int(file.Fd())
		interrupt := make(chan os.Signal, 1)
		signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		defer signal.Stop(interrupt)

		// Disable echo before showing the prompt. Raw mode delivers Ctrl-C
		// as a byte, but a wrapper can still forward an interrupt signal.
		state, err := term.MakeRaw(fd)
		if err != nil {
			return "", errors.New("cannot hide registration token input")
		}
		restored := make(chan error)
		finished := make(chan struct{})
		go func() {
			select {
			case sig := <-interrupt:
				// The terminal read can still be blocked.
				if term.Restore(fd, state) != nil {
					os.Exit(1)
				}
				os.Exit(128 + int(sig.(syscall.Signal)))
			case <-finished:
				restored <- term.Restore(fd, state)
			}
		}()
		defer func() {
			close(finished)
			if <-restored != nil {
				token, err = "", errors.New("cannot restore terminal settings")
			}
			if _, writeErr := fmt.Fprintln(out); err == nil && writeErr != nil {
				token, err = "", errors.New("cannot finish registration token prompt")
			}
		}()
		if _, err := fmt.Fprint(out, "Registration token: "); err != nil {
			return "", errors.New("cannot display registration token prompt")
		}
	} else {
		wait := time.AfterFunc(time.Second, func() {
			_, _ = fmt.Fprintln(out, "Waiting for a registration token on standard input (one line or EOF).")
		})
		defer wait.Stop()
	}

	return readTokenLine(in, interactive)
}

func readTokenLine(in io.Reader, interactive bool) (string, error) {
	reader := bufio.NewReaderSize(in, maxTokenBytes+5)
	line := make([]byte, 0, maxTokenBytes)
	var lineErr error
	pasting := false
	for {
		b, err := reader.ReadByte()
		if errors.Is(err, io.EOF) {
			if interactive {
				return "", errors.New("registration canceled")
			}
			break
		}
		if err != nil {
			return "", errors.New("cannot read registration token from standard input")
		}
		if interactive && b == '\x1b' {
			if !pasting && consumeMarker(reader, "[200~") {
				pasting = true
				continue
			}
			if pasting && consumeMarker(reader, "[201~") {
				if lineErr != nil {
					return "", lineErr
				}
				pasting = false
				continue
			}
		}
		if interactive {
			switch {
			case b == 3 || b == 4 || b == 26: // Ctrl-C, Ctrl-D, Ctrl-Z
				return "", errors.New("registration canceled")
			case !pasting && b == 21: // Ctrl-U
				line = line[:0]
				continue
			case !pasting && (b == '\b' || b == 127):
				if len(line) > 0 {
					line = line[:len(line)-1]
				}
				continue
			}
		}
		if b == '\n' || b == '\r' {
			if !pasting {
				break
			}
			if lineErr == nil {
				lineErr = errors.New("registration token must be one line")
			}
			continue
		}
		if lineErr != nil {
			continue
		}
		if len(line) == maxTokenBytes {
			lineErr = fmt.Errorf("registration token exceeds %d bytes", maxTokenBytes)
			if !interactive {
				return "", lineErr
			}
			continue
		}
		line = append(line, b)
	}
	if lineErr != nil {
		return "", lineErr
	}
	token := strings.Trim(string(line), " \t")
	if token == "" {
		return "", errors.New("registration token is empty")
	}
	for i := range len(token) {
		if token[i] < 0x21 || token[i] > 0x7e {
			return "", errors.New("registration token contains invalid characters (check the file encoding)")
		}
	}

	if err := checkTokenEnd(in, reader, interactive); err != nil {
		return "", err
	}
	return token, nil
}

func consumeMarker(reader *bufio.Reader, marker string) bool {
	for i := range len(marker) {
		prefix, err := reader.Peek(i + 1)
		if err != nil || prefix[i] != marker[i] {
			return false
		}
	}
	_, _ = reader.Discard(len(marker))
	return true
}

func checkTokenEnd(in io.Reader, reader *bufio.Reader, interactive bool) error {
	file, ok := in.(*os.File)
	var regular, pipe bool
	if ok && !interactive {
		info, err := file.Stat()
		if err != nil {
			return errors.New("cannot inspect registration token input")
		}
		regular = info.Mode().IsRegular()
		pipe = info.Mode()&os.ModeNamedPipe != 0
	}
	for n := 0; ; n++ {
		if reader.Buffered() == 0 && !regular {
			if !pipe {
				return nil
			}
			ready, err := pipeInputReady(file)
			if err != nil {
				return errors.New("cannot inspect registration token input")
			}
			if !ready {
				return nil
			}
		}
		b, err := reader.ReadByte()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errors.New("cannot read registration token from standard input")
		}
		if !strings.ContainsRune(" \t\r\n", rune(b)) {
			return errors.New("registration token must be one line")
		}
		if n >= maxTokenBytes {
			return fmt.Errorf("registration token has more than %d bytes of trailing whitespace", maxTokenBytes)
		}
	}
}
