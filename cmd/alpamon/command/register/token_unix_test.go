//go:build !windows

package register

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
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
	const start, end = "\x1b[200~", "\x1b[201~"
	largeInput := func(size int) string {
		return testRegistrationToken + "\n" + strings.Repeat("x", size-len(testRegistrationToken)-2) + "\n"
	}
	unmarkedSize := 12000
	if runtime.GOOS == "darwin" {
		// After the first line the reader stops, so the rest must fit in the macOS PTY queue.
		unmarkedSize = 900
	}
	server := registrationTestServer(t)
	for _, tc := range []struct {
		name, input, message string
		signal               syscall.Signal
	}{
		{"enter", testRegistrationToken + "\r", "Server registered successfully", 0},
		{"clear", "discard\x15" + testRegistrationToken + "\r", "Server registered successfully", 0},
		{"backspace", "x\x7f" + testRegistrationToken + "\n", "Server registered successfully", 0},
		{"bracketed paste", start + testRegistrationToken + end + "\r", "Server registered successfully", 0},
		{"paste correction", start + testRegistrationToken + "x" + end + "\x7f\x7fe\r", "Server registered successfully", 0},
		{"trailing newline", start + testRegistrationToken + "\n" + end + "\r", "Server registered successfully", 0},
		{"blank paste", start + "\n" + end + "\r" + testRegistrationToken + "\r", "Server registered successfully", 0},
		{"multiple lines", start + testRegistrationToken + "\nsecond\nthird\n" + end + "\r", "one line", 0},
		{"slow paste", start + testRegistrationToken + "\n", "one line", 0},
		{"interrupt paste", start + testRegistrationToken + "\n", "registration canceled", 0},
		{"long paste", start + strings.Repeat("x", 5000) + end + "\r", "too long", 0},
		{"slow long paste", start + strings.Repeat("x", 5000) + "\n", "too long", 0},
		{"long corrected", strings.Repeat("x", 5000) + "\x7f\r", "too long", 0},
		{"count edits", strings.Repeat("x\x7f", 2048) + testRegistrationToken + "\r", "too long", 0},
		{"count marks", start + strings.Repeat("x", 4090) + end + "\r", "too long", 0},
		{"paste", testRegistrationToken + "\nsecond\nthird\n", "Server registered successfully", 0},
		{"blank", "\n \t\n" + testRegistrationToken + "\n", "Server registered successfully", 0},
		{"second write", testRegistrationToken + "\n\n", "Server registered successfully", 0},
		{"large input", largeInput(unmarkedSize), "Server registered successfully", 0},
		{"large bracketed paste", start + largeInput(12000) + end + "\r", "too long", 0},
		{"invalid", "two words\nsecond\nthird\n", "invalid characters", 0},
		{"encoding", testRegistrationToken[:7] + "\xff", "invalid characters", 0},
		{"encoding and interrupt", testRegistrationToken + "\xff\r", "invalid characters", 0},
		{"paste encoding", start + testRegistrationToken + "\n\xc3\xa9" + end + "\r", "invalid characters", 0},
		{"paste sequence", start + "\x1b" + strings.Repeat("1", 300) + end + "\r", "cannot read registration token", 0},
		{"arrow key", testRegistrationToken + "\x1b[A\r", "Server registered successfully", 0},
		{"interrupt", testRegistrationToken + "\x03", "registration canceled", 0},
		{"interrupt and enter", "\x03" + testRegistrationToken + "\n", "registration canceled", 0},
		{"ctrl-z", "\x1a" + testRegistrationToken + "\n", "Server registered successfully", 0},
		{"ctrl-d", "\x04", "registration canceled", 0},
		{"ctrl-d after text", testRegistrationToken[:7] + "\x04", "registration canceled", 0},
		{"cancel", "\x04second\nthird\n", "registration canceled", 0},
		{"long line", strings.Repeat("x", 4096) + "\n", "too long", 0},
		{"interrupt signal", "", "", syscall.SIGINT},
		{"terminate", "", "", syscall.SIGTERM},
		{"hangup", "", "", syscall.SIGHUP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreground := tc.name == "ctrl-z"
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
			entered, resume := make(chan struct{}), make(chan struct{})
			if foreground {
				hold := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					close(entered)
					<-resume
					mockRegisterServer("new-id", nil)(w, r)
				}))
				t.Cleanup(hold.Close)
				t.Cleanup(func() { close(resume) })
				url = hold.URL
			} else if tc.message != "Server registered successfully" {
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
			if tc.name == "bracketed paste" {
				cmd.Stderr = tty
			}
			require.NoError(t, cmd.Start())
			const wantPrompt = "\x1b[?2004hRegistration token: "
			masterFD := int32(master.Fd())
			require.Eventually(t, func() bool {
				n, err := unix.Poll([]unix.PollFd{{Fd: masterFD, Events: unix.POLLIN}}, 0)
				return err == nil && n == 1
			}, 3*time.Second, time.Millisecond)
			prompt := make([]byte, len(wantPrompt))
			_, err = io.ReadFull(master, prompt)
			require.NoError(t, err)
			require.Equal(t, wantPrompt, string(prompt))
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
			case "second write", "terminate", "slow paste", "slow long paste", "interrupt paste", "encoding", "encoding and interrupt":
				// Wait for the reader or the first discard to empty the queue.
				require.Eventually(t, func() bool {
					ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
					return err == nil && ready == 0
				}, 5*time.Second, time.Millisecond)
				next := "second\nthird\n"
				switch tc.name {
				case "slow paste", "slow long paste":
					stdout, ok := output.(*os.File)
					require.True(t, ok)
					for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
						timeout := int(time.Until(deadline).Milliseconds()) + 1
						ready, err := unix.Poll([]unix.PollFd{{Fd: int32(stdout.Fd()), Events: unix.POLLIN}}, max(0, timeout))
						if err == unix.EINTR {
							continue
						}
						require.NoError(t, err)
						require.Zero(t, ready, "prompt ended before the paste was complete")
					}
					next = "second" + end + "\r"
				case "encoding":
					next = testRegistrationToken[7:] + "\r"
				case "interrupt paste", "encoding and interrupt":
					next = "\x03"
				}
				_, err = io.WriteString(master, next)
				require.NoError(t, err)
			}
			if foreground {
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("registration did not start")
				}
				_, err = io.WriteString(master, "\x1a")
				require.NoError(t, err)
				var status unix.WaitStatus
				require.Eventually(t, func() bool {
					pid, err := unix.Wait4(cmd.Process.Pid, &status, unix.WUNTRACED|unix.WNOHANG, nil)
					return err == nil && pid == cmd.Process.Pid && status.Stopped()
				}, 3*time.Second, time.Millisecond)
				assert.Equal(t, syscall.SIGTSTP, status.StopSignal())
				require.NoError(t, cmd.Process.Signal(syscall.SIGCONT))
				resume <- struct{}{}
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
			assert.NotContains(t, string(data), "\x1b[?2004")
			assert.NotContains(t, string(data), "Registration token: ")
			assert.NotContains(t, screen, testRegistrationToken)
			assert.NotContains(t, screen, "second")
			if foreground {
				screen = strings.TrimSuffix(screen, "^Z")
			}
			assert.True(t, strings.HasSuffix(screen, "\x1b[?2004l"))
			screen = strings.TrimSuffix(screen, "\x1b[?2004l")
			screen = strings.ReplaceAll(screen, "Registration token: ", "")
			assert.Empty(t, strings.Trim(screen, "\r\n\a"))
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

func TestRegisterTokenReadOnlyTerminal(t *testing.T) {
	master, tty, err := pty.Open()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, master.Close()) })
	t.Cleanup(func() { assert.NoError(t, tty.Close()) })
	in, err := os.Open(tty.Name())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, in.Close()) })
	_, err = io.WriteString(master, "a\n")
	require.NoError(t, err)
	var stderr bytes.Buffer
	token, err := readRegistrationToken(in, &stderr)
	assert.ErrorContains(t, err, "pipe or file")
	assert.Empty(t, token)
	assert.Empty(t, stderr.String())
}
