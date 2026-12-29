//go:build !windows

package register

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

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
		{"bracketed paste", "\x1b[200~" + testRegistrationToken + "\x1b[201~\r", "Server registered successfully", 0},
		{"slow paste", "\x1b[200~" + testRegistrationToken + "\n", "one line", 0},
		{"interrupt paste", "\x1b[200~" + testRegistrationToken + "\n", "", syscall.SIGINT},
		{"paste", testRegistrationToken + "\nsecond\nthird\n", "Server registered successfully", 0},
		{"blank", "\n \t\n" + testRegistrationToken + "\n", "Server registered successfully", 0},
		{"second write", testRegistrationToken + "\n\n", "Server registered successfully", 0},
		{"large input", testRegistrationToken + "\n" + strings.Repeat("x", 12000-len(testRegistrationToken)-2) + "\n", "Server registered successfully", 0},
		{"invalid", "two words\nsecond\nthird\n", "invalid characters", 0},
		{"arrow key", testRegistrationToken + "\x1b[A\r", "invalid characters", 0},
		{"interrupt", testRegistrationToken + "\x03", "", syscall.SIGINT},
		{"interrupt and enter", "\x03" + testRegistrationToken + "\n", "", syscall.SIGINT},
		{"ctrl-z", "\x1a" + testRegistrationToken + "\n", "Server registered successfully", 0},
		{"ctrl-d", "\x04", "registration canceled", 0},
		{"cancel", "\x04second\nthird\n", "registration canceled", 0},
		{"long line", strings.Repeat("x", terminalLineLimit-1) + "\n", "terminal line limit", 0},
		{"interrupt signal", "", "", syscall.SIGINT},
		{"terminate", "", "", syscall.SIGTERM},
		{"hangup", "", "", syscall.SIGHUP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreground := strings.ContainsAny(tc.input, "\x03\x1a") || tc.name == "interrupt paste"
			var master, tty *os.File
			if foreground && os.Getenv("TEST_REGISTER_CTTY") == "1" {
				master, tty = os.NewFile(3, "master"), os.Stdin
			} else {
				var err error
				master, tty, err = pty.Open()
				require.NoError(t, err)
				t.Cleanup(func() { assert.NoError(t, master.Close()) })
				t.Cleanup(func() { assert.NoError(t, tty.Close()) })
				// macOS revokes the controlling terminal when the session leader exits.
				// The test owns it while the command runs in the foreground.
				if foreground {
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
			url := server.URL
			if tc.name == "slow paste" || tc.name == "interrupt paste" {
				unexpected := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Error("unexpected registration request")
				}))
				t.Cleanup(unexpected.Close)
				url = unexpected.URL
			}
			cmd := registerCommand(t, url, "--token-stdin")
			cmd.Stdin = tty
			if foreground {
				cmd.SysProcAttr = &syscall.SysProcAttr{Foreground: true, Ctty: fd}
			}
			output, err := cmd.StdoutPipe()
			require.NoError(t, err)
			cmd.Stderr = cmd.Stdout
			paste := strings.HasPrefix(tc.input, "\x1b[200~")
			var promptReader io.Reader = output
			wantPrompt := "Registration token: "
			if paste {
				cmd.Stderr = tty
				promptReader = master
				wantPrompt = "\x1b[?2004h" + wantPrompt
			}
			require.NoError(t, cmd.Start())
			reader := bufio.NewReader(promptReader)
			prompt, err := reader.ReadString(':')
			require.NoError(t, err)
			space, err := reader.ReadByte()
			require.NoError(t, err)
			require.Equal(t, wantPrompt, prompt+string(space))
			if tc.input == "" {
				require.NoError(t, cmd.Process.Signal(tc.signal))
				if tc.name == "terminate" {
					_, err = io.WriteString(master, "\n")
					require.NoError(t, err)
				}
			} else {
				_, err = io.WriteString(master, tc.input)
				require.NoError(t, err)
			}
			switch tc.name {
			case "second write", "terminate", "slow paste", "interrupt paste":
				// Wait for the reader or the first discard to empty the queue.
				require.Eventually(t, func() bool {
					ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
					return err == nil && ready == 0
				}, 5*time.Second, time.Millisecond)
				next := "second\nthird\n"
				switch tc.name {
				case "slow paste":
					for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
						timeout := int(time.Until(deadline).Milliseconds()) + 1
						ready, err := unix.Poll([]unix.PollFd{{Fd: int32(master.Fd()), Events: unix.POLLIN}}, max(0, timeout))
						if err == unix.EINTR {
							continue
						}
						require.NoError(t, err)
						require.Zero(t, ready, "prompt ended before the paste was complete")
					}
					next = "second\x1b[201~\r"
				case "interrupt paste":
					next = "\x03"
				}
				_, err = io.WriteString(master, next)
				require.NoError(t, err)
			}
			data, err := io.ReadAll(output)
			require.NoError(t, err)
			err = cmd.Wait()
			screen := ""
			fds := []unix.PollFd{{Fd: int32(master.Fd()), Events: unix.POLLIN}}
			for {
				ready, err := unix.Poll(fds, 0)
				require.NoError(t, err)
				if ready == 0 {
					break
				}
				require.Equal(t, int16(unix.POLLIN), fds[0].Revents)
				var buf [1024]byte
				n, err := master.Read(buf[:])
				require.NoError(t, err)
				screen += string(buf[:n])
			}
			if paste {
				assert.True(t, strings.HasPrefix(screen, "\x1b[?2004l"))
				assert.NotContains(t, screen, "second")
				data = append(data, screen...)
			} else {
				assert.NotContains(t, string(data), "\x1b[?2004")
				// macOS can ring the terminal bell when the input queue fills.
				if tc.name == "large input" {
					screen = strings.Trim(screen, "\a")
				}
				require.Empty(t, screen, "terminal echoed input")
			}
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
			if !foreground {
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
