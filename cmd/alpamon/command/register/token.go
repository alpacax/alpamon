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
	// Allow two CRLFs and one byte beyond them to detect a second token.
	reader := bufio.NewReaderSize(in, maxTokenBytes+5)
	line := make([]byte, 0, maxTokenBytes)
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
		if interactive {
			switch b {
			case 3, 4, 26: // Ctrl-C, Ctrl-D, Ctrl-Z
				return "", errors.New("registration canceled")
			case 21: // Ctrl-U
				line = line[:0]
				continue
			case '\b', 127:
				if len(line) > 0 {
					line = line[:len(line)-1]
				}
				continue
			}
		}
		if b == '\n' || b == '\r' {
			break
		}
		if len(line) == maxTokenBytes {
			// Keep the rest of a pasted line out of the shell.
			for interactive && b != '\r' && b != '\n' && b != 3 && b != 4 && b != 26 {
				b, err = reader.ReadByte()
				if err != nil {
					break
				}
			}
			return "", fmt.Errorf("registration token exceeds %d bytes", maxTokenBytes)
		}
		line = append(line, b)
	}
	token := string(line)
	if interactive && strings.HasPrefix(token, "\x1b[200~") && strings.HasSuffix(token, "\x1b[201~") {
		token = strings.TrimSuffix(strings.TrimPrefix(token, "\x1b[200~"), "\x1b[201~")
	}
	token = strings.Trim(token, " \t")
	if token == "" {
		return "", errors.New("registration token is empty")
	}
	for i := range len(token) {
		if token[i] < 0x21 || token[i] > 0x7e {
			return "", errors.New("registration token contains invalid characters (check the file encoding)")
		}
	}

	// A pipe can stay open after sending the line.
	rest, err := reader.Peek(reader.Buffered())
	if err != nil || strings.Trim(string(rest), " \t\r\n") != "" {
		return "", errors.New("registration token must be one line")
	}
	return token, nil
}
