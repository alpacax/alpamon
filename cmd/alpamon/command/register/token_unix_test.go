//go:build !windows

package register

import (
	"io"
	"os"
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
		{"bracketed paste", "\x1b[200~" + testRegistrationToken + "\x1b[201~\r", "Server registered successfully", 0},
		{"paste", "\x1b[200~first\r", "one line", 0},
		{"long paste", "\x1b[200~" + strings.Repeat("x", 4097) + "\n", "4096", 0},
		{"arrow key", testRegistrationToken + "\x1b[A\r", "invalid characters", 0},
		{"interrupt", testRegistrationToken + "\x03", "registration canceled", 0},
		{"ctrl-d", testRegistrationToken + "\x04\r", "registration canceled", 0},
		{"ctrl-z", testRegistrationToken + "\x1a\r", "registration canceled", 0},
		{"interrupt signal", "", "", syscall.SIGINT},
		{"terminate", "", "", syscall.SIGTERM},
		{"hangup", "", "", syscall.SIGHUP},
		{"oversized paste", strings.Repeat("x", 10000) + "\n", "4096", 0},
		{"paste two lines", testRegistrationToken + "\nsecond\n", "one line", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, tty, err := pty.Open()
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, master.Close()) })
			t.Cleanup(func() { assert.NoError(t, tty.Close()) })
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
			split := tc.name == "paste" || tc.name == "long paste"
			if tc.signal != 0 {
				require.NoError(t, cmd.Process.Signal(tc.signal))
			} else {
				_, err = io.WriteString(master, tc.input)
				require.NoError(t, err)
				if split {
					fd := output.(*os.File).Fd()
					n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 100)
					require.NoError(t, err)
					assert.Zero(t, n)
					_, err = io.WriteString(master, testRegistrationToken+"\x1b[201~")
					require.NoError(t, err)
				}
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
			if tc.name == "oversized paste" || split {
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
