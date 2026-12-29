package register

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testRegistrationToken = "sample-registration-value"

func TestRegisterCommandHelper(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 || i+1 >= len(os.Args) {
		return
	}
	configPath = os.Args[i+1]
	localSudoPolicyPath = configPath + ".policy"
	policyRetryPath = configPath + ".retry"
	apiToken = ""
	detectPlatformFn = func() (string, error) { return "debian", nil }
	ensureInstalledFn = func(in io.Reader) (bool, error) {
		if os.Getenv("TEST_REGISTER_RELAUNCH") == "1" {
			if runtime.GOOS == "windows" {
				return ensureInstalled(in)
			}
			child := registerCommand(t, serverURL, "--token-stdin")
			child.Stdin, child.Stdout, child.Stderr = in, os.Stdout, os.Stderr
			child.Env = append(os.Environ(), "TEST_REGISTER_RELAUNCH=0")
			return true, child.Run()
		}
		fmt.Println("install called")
		return false, nil
	}
	writeConfigFileFn = func(*RegisterResponse) error { return nil }
	ensureDirectoriesFn = func() error { return nil }
	startServiceFn = func() error { return nil }
	stopServiceFn = func() error { return nil }
	RegisterCmd.SetArgs(os.Args[i+2:])
	if err := RegisterCmd.Execute(); err != nil {
		t.Fail()
	}
}

func registerCommand(t *testing.T, url string, flags ...string) *exec.Cmd {
	t.Helper()
	args := []string{"-test.run=^TestRegisterCommandHelper$", "--", filepath.Join(t.TempDir(), "alpamon.conf"), "--url", url, "--no-cloud-probe"}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	return exec.CommandContext(ctx, os.Args[0], append(args, flags...)...)
}

func registrationTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != `token="`+testRegistrationToken+`"` {
			t.Error("unexpected registration token")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mockRegisterServer("new-id", nil)(w, r)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestRegisterToken(t *testing.T) {
	const child = "child registers with the token from stdin"
	server := registrationTestServer(t)
	for _, source := range []string{"pipe", "file", "flag", child} {
		t.Run(source, func(t *testing.T) {
			cmd := registerCommand(t, server.URL, "--token-stdin")
			switch source {
			case "pipe":
				in, out, err := os.Pipe()
				require.NoError(t, err)
				t.Cleanup(func() { assert.NoError(t, in.Close()) })
				t.Cleanup(func() { assert.NoError(t, out.Close()) })
				_, err = io.WriteString(out, testRegistrationToken+"\n")
				require.NoError(t, err)
				cmd.Stdin = in
			case "file":
				f, err := os.CreateTemp(t.TempDir(), "input")
				require.NoError(t, err)
				t.Cleanup(func() { assert.NoError(t, f.Close()) })
				_, err = io.WriteString(f, " \t"+testRegistrationToken+"\t \r\n\r\n")
				require.NoError(t, err)
				_, err = f.Seek(0, io.SeekStart)
				require.NoError(t, err)
				cmd.Stdin = f
			case child:
				cmd.Env = append(os.Environ(), "TEST_REGISTER_RELAUNCH=1", "ProgramFiles="+t.TempDir())
				cmd.Stdin = strings.NewReader(testRegistrationToken)
			case "flag":
				cmd = registerCommand(t, server.URL, "--token", testRegistrationToken)
			}
			output, err := cmd.CombinedOutput()
			require.NoError(t, err)
			if source == child && runtime.GOOS == "windows" {
				assert.Contains(t, string(output), "Re-running register")
			}
			assert.Contains(t, string(output), "Server registered successfully")
			assert.NotContains(t, string(output), testRegistrationToken)
		})
	}
}

func TestRegisterInvalidTokenBeforeInstall(t *testing.T) {
	for _, tc := range []struct {
		name           string
		flags          []string
		input, message string
	}{
		{"neither", nil, "", "token token-stdin"},
		{"both", []string{"--token", testRegistrationToken, "--token-stdin"}, "", "token token-stdin"},
		{"disabled", []string{"--token-stdin=false"}, "", "empty"},
		{"empty flag", []string{"--token="}, "", "empty"},
		{"empty", []string{"--token-stdin"}, "", "empty"},
		{"blank", []string{"--token-stdin"}, " \r\n", "empty"},
		{"two lines", []string{"--token-stdin"}, testRegistrationToken + "\nsecond\n", "one line"},
		{"file", []string{"--token-stdin"}, testRegistrationToken + "\nsecond\n", "one line"},
		{"padded file", []string{"--token-stdin"}, testRegistrationToken + "\n" + strings.Repeat(" ", maxTokenBytes) + "second\n", "one line"},
		{"large file", []string{"--token-stdin"}, testRegistrationToken + "\n" + strings.Repeat(" ", maxTokenBytes+1), "trailing whitespace"},
		{"UTF-8 BOM", []string{"--token-stdin"}, "\xef\xbb\xbf" + testRegistrationToken, "invalid characters (check the file encoding)"},
		{"UTF-16", []string{"--token-stdin"}, "\xff\xfet\x00o\x00\r\x00\n\x00", "invalid characters"},
		{"internal space", []string{"--token-stdin"}, "two words", "invalid characters"},
		{"internal tab", []string{"--token-stdin"}, "two\twords", "invalid characters"},
		{"delete", []string{"--token-stdin"}, testRegistrationToken + "\x7f", "invalid characters"},
		{"too long", []string{"--token-stdin"}, strings.Repeat("x", 4097), "4096"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := registerCommand(t, "http://127.0.0.1:1", append(tc.flags, "--force")...)
			path := cmd.Args[3]
			require.NoError(t, os.WriteFile(path, []byte("previous"), 0o600))
			cmd.Stdin = strings.NewReader(tc.input)
			if strings.HasSuffix(tc.name, "file") {
				input := filepath.Join(t.TempDir(), "input")
				require.NoError(t, os.WriteFile(input, []byte(tc.input), 0o600))
				f, err := os.Open(input)
				require.NoError(t, err)
				t.Cleanup(func() { assert.NoError(t, f.Close()) })
				cmd.Stdin = f
			}
			output, err := cmd.CombinedOutput()
			require.Error(t, err)
			assert.Contains(t, string(output), tc.message)
			assert.NotContains(t, string(output), "install called")
			assert.NotContains(t, string(output), testRegistrationToken)
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "previous", string(data))
		})
	}
}

func TestRegistrationTokenPipe(t *testing.T) {
	in, out, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, in.Close()) })
	t.Cleanup(func() { assert.NoError(t, out.Close()) })
	reader := bufio.NewReaderSize(in, 16)
	_, err = io.WriteString(out, "first\n"+strings.Repeat(" ", 32)+"second\n")
	require.NoError(t, err)
	_, err = reader.ReadString('\n')
	require.NoError(t, err)
	assert.ErrorContains(t, checkTokenEnd(in, reader, false), "one line")
}

func TestRegisterFailureReason(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "scope required for "+testRegistrationToken+" ("+testRegistrationToken+")", http.StatusForbidden)
	}))
	defer server.Close()
	for _, flags := range [][]string{{"--token-stdin"}, {"--token", testRegistrationToken}} {
		t.Run(flags[0], func(t *testing.T) {
			cmd := registerCommand(t, server.URL, flags...)
			cmd.Stdin = strings.NewReader(testRegistrationToken)
			output, err := cmd.CombinedOutput()
			require.Error(t, err)
			assert.Contains(t, string(output), "registration failed (status 403): scope required for [redacted] ([redacted])")
			assert.NotContains(t, string(output), testRegistrationToken)
		})
	}
}

func TestRegistrationTokenWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		in, out := io.Pipe()
		var message bytes.Buffer
		go func() {
			<-time.After(2 * time.Second)
			_, err := io.WriteString(out, testRegistrationToken+"\n")
			assert.NoError(t, err)
			assert.NoError(t, out.Close())
		}()
		token, err := readRegistrationToken(in, &message)
		require.NoError(t, err)
		assert.Equal(t, testRegistrationToken, token)
		synctest.Wait()
		assert.Contains(t, message.String(), "Waiting for a registration token on standard input")
		assert.NotContains(t, message.String(), token)
	})
}

func TestRegistrationTokenLimit(t *testing.T) {
	want := "!" + strings.Repeat("x", 4094) + "~"
	token, err := readTokenLine(strings.NewReader("\x1b[200~"+want+"\x1b[201~\r"), true)
	require.NoError(t, err)
	assert.Equal(t, want, token)
	for _, ending := range []string{"", "\n", "\r\n", "\n\n", "\r\n\r\n"} {
		token, err := readRegistrationToken(strings.NewReader(want+ending), io.Discard)
		require.NoError(t, err)
		assert.Equal(t, want, token)
	}
}
