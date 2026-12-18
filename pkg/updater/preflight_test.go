package updater

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/testutil"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSelfUpdateTLSRefusal(t *testing.T) {
	level := zerolog.GlobalLevel()
	t.Cleanup(func() { zerolog.SetGlobalLevel(level) })
	original := config.GlobalSettings
	t.Cleanup(func() { config.GlobalSettings = original })
	dir := t.TempDir()
	first := filepath.Join(dir, "agent.conf")
	fallback := filepath.Join(dir, "fallback.conf")
	body := "[server]\nurl = https://127.0.0.1:1\nid = test\nkey = test\n[ssl]\n"
	require.NoError(t, os.WriteFile(fallback, []byte(body+"verify = true"), 0600))
	config.InitSettings(config.LoadConfig([]string{first, fallback}, "/ws", "/control"))
	require.NoError(t, os.WriteFile(first, []byte(body+"ca_cert = nonexistent"), 0600))
	err := SelfUpdate(t.Context(), "v2.5.0", Options{})
	assert.ErrorContains(t, err, "TLS check failed. invalid bundle. Add to [ssl] in "+first)
	assert.False(t, selfUpdateInFlight.Load())
}

func TestTLSRefusalKeepsPathOnOneLine(t *testing.T) {
	err := &TLSPreflightError{path: "config\r\nfile", cause: "invalid bundle"}
	assert.Contains(t, err.Error(), `Add to [ssl] in config\r\nfile: verify = true`)
	err.cause = "route unavailable"
	assert.Contains(t, err.Error(), `Configuration file: config\r\nfile.`)
	assert.NotContains(t, err.Error(), "\n")
}

func TestUpgradeTLSConfig(t *testing.T) {
	original := config.GlobalSettings
	t.Cleanup(func() { config.GlobalSettings = original })
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.conf")
	ca := filepath.Join(dir, "sensitive.pem")
	require.NoError(t, os.WriteFile(ca, []byte("sensitive invalid certificate"), 0600))
	config.InitSettings(config.Settings{ConfigPath: path})
	write := func(url string) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte("[server]\nurl = "+url+"\n[ssl]\nca_cert = "+ca), 0600))
	}
	write("http://127.0.0.1")
	require.NoError(t, CheckUpgradeTLS(t.Context()))
	write("https://127.0.0.1")
	err := CheckUpgradeTLS(t.Context())
	require.ErrorContains(t, err, "TLS check failed. invalid bundle.")
	assert.NotContains(t, err.Error(), "sensitive")
	for _, server := range []string{"invalid", "https://", "https://sensitive@127.0.0.1:bad", "https://127.0.0.1:99999", "http://:80"} {
		write(server)
		err := CheckUpgradeTLS(t.Context())
		require.ErrorContains(t, err, "TLS check failed. configuration unreadable.")
		assert.NotContains(t, err.Error(), "sensitive")
	}
	require.NoError(t, os.WriteFile(path, []byte("[invalid"), 0600))
	assert.ErrorContains(t, CheckUpgradeTLS(t.Context()), "TLS check failed. configuration unreadable.")
	require.NoError(t, os.Remove(path))
	assert.ErrorContains(t, CheckUpgradeTLS(t.Context()), "TLS check failed. configuration unreadable.")
}

func TestUpgradeTLSBundleSize(t *testing.T) {
	cert, ca := testutil.LoopbackCertificate(t)
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	original := config.GlobalSettings
	t.Cleanup(func() { config.GlobalSettings = original })
	path := filepath.Join(t.TempDir(), "agent.conf")
	require.NoError(t, os.WriteFile(path, []byte("[server]\nurl = "+srv.URL+"\n[ssl]\nca_cert = "+ca), 0600))
	config.InitSettings(config.Settings{ConfigPath: path})
	pem, err := os.ReadFile(ca)
	require.NoError(t, err)
	// The trusted root is beyond the first MiB.
	require.NoError(t, os.WriteFile(ca, append([]byte(strings.Repeat("\n", 1<<20)), pem...), 0600))
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	cfg, err := utils.NewTLSConfig(true, ca)
	require.NoError(t, err)
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: "127.0.0.1", Roots: cfg.RootCAs})
	require.NoError(t, err)
	require.NoError(t, CheckUpgradeTLS(t.Context()))
}

func TestUpgradeTLSDeadline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	require.NoError(t, listener.(*net.TCPListener).SetDeadline(time.Now().Add(5*time.Second)))
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- probeRoutes(ctx, "https://"+listener.Addr().String(), &tls.Config{})
	}()
	conn, err := listener.Accept()
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	n, err := io.Copy(io.Discard, conn)
	require.Positive(t, n)
	assert.NoError(t, err)
	assert.Error(t, <-done)
}

// net/http caches the proxy environment, so each probe runs in a fresh process.
func TestUpgradeTLSProxy(t *testing.T) {
	if path := os.Getenv("ALPAMON_TEST_PROBE_CONFIG"); path != "" {
		config.InitSettings(config.LoadConfig([]string{path}, "/ws", "/control"))
		err := CheckUpgradeTLS(t.Context())
		if cause := os.Getenv("ALPAMON_TEST_PROBE_CAUSE"); cause != "" {
			require.ErrorContains(t, err, "TLS check failed. "+cause+".")
			assert.NotContains(t, err.Error(), "sensitive")
		} else {
			require.NoError(t, err)
		}
		return
	}
	cert, ca := testutil.LoopbackCertificate(t)
	for _, tc := range []struct {
		name, scheme, host, cause string
	}{
		{"both routes", "http", "console.example.test", ""},
		{"SOCKS5 with auth", "socks5", "console.example.test", ""},
		{"wrong name", "http", "wrong.example.test", "name/date mismatch"},
		{"proxy refused WSS", "http", "console.example.test", "route unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer func() { _ = listener.Close() }()
			path := filepath.Join(t.TempDir(), "agent.conf")
			body := "[server]\nurl = https://sensitive:example@" + tc.host + ":8000/sensitive?value=sensitive\nid = test\nkey = sensitive\n[ssl]\nca_cert = " + ca
			require.NoError(t, os.WriteFile(path, []byte(body), 0600))
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestUpgradeTLSProxy$")
			cmd.Env = []string{"ALPAMON_TEST_PROBE_CONFIG=" + path, "ALPAMON_TEST_PROBE_CAUSE=" + tc.cause,
				"HTTPS_PROXY=" + tc.scheme + "://test:sensitive@" + listener.Addr().String()}
			done := make(chan error, 1)
			go func() {
				err := cmd.Run()
				_ = listener.Close()
				done <- err
			}()
			for _, port := range []int{8000, 8081} {
				conn, err := listener.Accept()
				require.NoError(t, err)
				defer func() { _ = conn.Close() }()
				if tc.scheme == "socks5" {
					acceptSOCKS5(t, conn, tc.host, port)
				} else {
					r, err := http.ReadRequest(bufio.NewReader(conn))
					require.NoError(t, err)
					_ = r.Body.Close()
					assert.Equal(t, http.MethodConnect, r.Method)
					assert.NotEmpty(t, r.Header.Get("Proxy-Authorization"))
					assert.Empty(t, r.Header.Get("Authorization"))
					assert.Equal(t, tc.host+":"+strconv.Itoa(port), r.Host)
					if port == 8081 && tc.cause != "" {
						_, _ = io.WriteString(conn, "HTTP/1.1 407\r\nContent-Length: 0\r\n\r\n")
						break
					}
					_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
					require.NoError(t, err)
				}
				server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
				defer func() { _ = server.Close() }()
				req, err := http.ReadRequest(bufio.NewReader(server))
				if tc.cause == "name/date mismatch" {
					require.Error(t, err)
					break
				}
				require.NoError(t, err)
				_ = req.Body.Close()
				assert.Empty(t, req.Header.Get("Authorization"))
				assert.Empty(t, req.Header.Get("Proxy-Authorization"))
				assert.Equal(t, "/", req.RequestURI)
				assert.Equal(t, port == 8081, websocket.IsWebSocketUpgrade(req))
				_, err = io.WriteString(server, "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
				require.NoError(t, err)
			}
			require.NoError(t, <-done)
		})
	}
}

// acceptSOCKS5 negotiates username/password authentication and accepts a
// domain-name CONNECT without forwarding traffic outside the test.
func acceptSOCKS5(t *testing.T, conn net.Conn, host string, port int) {
	t.Helper()
	read := func(n int) []byte {
		t.Helper()
		b := make([]byte, n)
		_, err := io.ReadFull(conn, b)
		require.NoError(t, err)
		return b
	}
	write := func(b ...byte) {
		t.Helper()
		_, err := conn.Write(b)
		require.NoError(t, err)
	}
	greeting := read(2)
	require.Equal(t, byte(5), greeting[0])
	require.Contains(t, read(int(greeting[1])), byte(2))
	write(5, 2)
	require.Equal(t, byte(1), read(1)[0])
	require.Equal(t, "test", string(read(int(read(1)[0]))))
	require.Equal(t, "sensitive", string(read(int(read(1)[0]))))
	write(1, 0)
	require.Equal(t, []byte{5, 1, 0, 3}, read(4))
	require.Equal(t, host, string(read(int(read(1)[0]))))
	require.Equal(t, []byte{byte(port >> 8), byte(port)}, read(2))
	write(5, 0, 0, 1, 127, 0, 0, 1, 0, 80)
}
