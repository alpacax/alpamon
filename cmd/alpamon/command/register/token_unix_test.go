//go:build !windows

package register

import (
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/creack/pty"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func TestRegisterTokenPrompt(t *testing.T) {
	server := registrationTestServer(t)
	for _, tc := range []struct {
		name, input, message string
		signal               syscall.Signal
	}{
		{"enter", testRegistrationToken + "\r", "Server registered successfully", 0},
		{"clear", "discard\x15" + testRegistrationToken + "\r", "Server registered successfully", 0},
		{"backspace", "x\x7f" + testRegistrationToken + "\n", "Server registered successfully", 0},
		{"bracketed paste", "\x1b[200~" + testRegistrationToken + "\x1b[201~\r", "invalid characters", 0},
		{"paste", testRegistrationToken + "\nsecond\nthird\n", "Server registered successfully", 0},
		{"blank", "\nsecond\nthird\n", "empty", 0},
		{"arrow key", testRegistrationToken + "\x1b[A\r", "invalid characters", 0},
		{"interrupt", testRegistrationToken + "\x03", "", syscall.SIGINT},
		{"ctrl-d", "\x04", "registration canceled", 0},
		{"cancel", "\x04second\nthird\n", "registration canceled", 0},
		{"long line", strings.Repeat("x", maxTokenBytes+1) + "\n", "terminal line limit", 0},
		{"interrupt signal", "", "", syscall.SIGINT},
		{"terminate", "", "", syscall.SIGTERM},
		{"hangup", "", "", syscall.SIGHUP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "long line" && runtime.GOOS != "linux" {
				t.Skip("Linux terminal line limit")
			}
			ctrlC := tc.signal == syscall.SIGINT && tc.input != ""
			var master, tty *os.File
			if ctrlC && os.Getenv("TEST_REGISTER_CTTY") == "1" {
				signal.Ignore(os.Interrupt)
				defer signal.Reset(os.Interrupt)
				master, tty = os.NewFile(3, "master"), os.Stdin
			} else {
				var err error
				master, tty, err = pty.Open()
				require.NoError(t, err)
				t.Cleanup(func() { assert.NoError(t, master.Close()) })
				t.Cleanup(func() { assert.NoError(t, tty.Close()) })
				// macOS revokes the controlling terminal when the session leader exits.
				// Let the test own it until it checks the terminal after Ctrl-C.
				if ctrlC {
					run := "^" + strings.ReplaceAll(t.Name(), "/", "$/^") + "$"
					owner := exec.CommandContext(t.Context(), os.Args[0], "-test.run="+run)
					owner.Env = append(os.Environ(), "TEST_REGISTER_CTTY=1")
					owner.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
					owner.Stdin = tty
					owner.ExtraFiles = []*os.File{master}
					output, err := owner.CombinedOutput()
					require.NoError(t, err, "%s", output)
					return
				}
			}
			fd := int(tty.Fd())
			before, err := term.GetState(fd)
			require.NoError(t, err)
			cmd := registerCommand(t, server.URL, "--token-stdin")
			cmd.Stdin = tty
			output, err := cmd.StdoutPipe()
			require.NoError(t, err)
			cmd.Stderr = cmd.Stdout
			require.NoError(t, cmd.Start())
			prompt := make([]byte, len("Registration token: "))
			_, err = io.ReadFull(output, prompt)
			require.NoError(t, err)
			require.Equal(t, "Registration token: ", string(prompt))
			if tc.input == "" {
				require.NoError(t, cmd.Process.Signal(tc.signal))
			} else {
				_, err = io.WriteString(master, tc.input)
				require.NoError(t, err)
			}
			data, err := io.ReadAll(output)
			require.NoError(t, err)
			err = cmd.Wait()
			if tc.message == "Server registered successfully" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				if tc.signal != 0 {
					assert.Equal(t, 128+int(tc.signal), cmd.ProcessState.ExitCode())
				}
				assert.NotContains(t, string(data), "install called")
			}
			if tc.message != "" {
				assert.Contains(t, string(data), tc.message)
			}
			assert.NotContains(t, string(data), testRegistrationToken)
			ready, err := unix.Poll([]unix.PollFd{{Fd: int32(master.Fd()), Events: unix.POLLIN}}, 0)
			require.NoError(t, err)
			assert.Zero(t, ready, "terminal echoed input")
			if tc.name == "paste" || tc.name == "blank" || tc.name == "cancel" {
				_, err = io.WriteString(master, "\n")
				require.NoError(t, err)
				buf := make([]byte, 8)
				n, err := tty.Read(buf)
				require.NoError(t, err)
				assert.Equal(t, "\n", string(buf[:n]))
			}
			after, err := term.GetState(fd)
			require.NoError(t, err)
			assert.Equal(t, before, after)
		})
	}
}
