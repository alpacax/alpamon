package runner

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/testutil"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWebSocketCAErrors(t *testing.T) {
	prev, logger := config.GlobalSettings, log.Logger
	t.Cleanup(func() { config.GlobalSettings, log.Logger = prev, logger })
	path := filepath.Join(t.TempDir(), "private-path.pem")
	config.GlobalSettings = config.Settings{SSLVerify: true, CaCert: path}
	for _, cause := range []string{"ca_cert not found", "no PEM certificates"} {
		var buf bytes.Buffer
		log.Logger = zerolog.New(&buf)
		cfg := websocketTLSConfig()
		assert.False(t, cfg.InsecureSkipVerify)
		assert.NotNil(t, cfg.RootCAs)
		assert.Contains(t, buf.String(), cause)
		assert.NotContains(t, buf.String(), "private-path")
		assert.NotContains(t, buf.String(), "private-content")
		require.NoError(t, os.WriteFile(path, []byte("private-content"), 0600))
	}
}

func TestPrivateCAAllRoutes(t *testing.T) {
	level := zerolog.GlobalLevel()
	t.Cleanup(func() { zerolog.SetGlobalLevel(level) })
	cert, ca := testutil.LoopbackCertificate(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !websocket.IsWebSocketUpgrade(r) {
			w.WriteHeader(http.StatusOK)
			return
		}
		u := websocket.Upgrader{}
		conn, err := u.Upgrade(w, r, nil)
		if err == nil {
			_ = conn.Close()
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	prev := config.GlobalSettings
	t.Cleanup(func() { config.GlobalSettings = prev })
	for _, tc := range []struct {
		name, ssl       string
		verify, connect bool
	}{
		{"private bundle", "verify = true\nca_cert = " + ca, true, true},
		{"system roots only", "verify = true", true, false},
		{"explicit false", "verify = false\nca_cert = missing", false, true},
		{"missing key", "ca_cert = missing", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.conf")
			require.NoError(t, os.WriteFile(path, []byte("[server]\nurl = "+srv.URL+"\nid = test\nkey = test\n[ssl]\n"+tc.ssl), 0600))
			settings := config.LoadConfig([]string{path}, "/ws", "/control")
			config.InitSettings(settings)
			assert.Equal(t, tc.verify, settings.SSLVerify)
			check := func(err error) {
				t.Helper()
				if tc.connect {
					assert.NoError(t, err)
				} else {
					var rejection *tls.CertificateVerificationError
					require.ErrorAs(t, err, &rejection)
					require.NotEmpty(t, rejection.UnverifiedCertificates)
					assert.Equal(t, cert.Certificate[0], rejection.UnverifiedCertificates[0].Raw)
				}
			}
			tr, err := utils.NewTransport()
			require.NoError(t, err)
			defer tr.CloseIdleConnections()
			resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
			if err == nil {
				_ = resp.Body.Close()
			}
			check(err)
			url := "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws"
			conn, err := dialWebsocket(t.Context(), url, nil)
			if conn != nil {
				_ = conn.Close()
			}
			check(err)
			dialer := newTunnelDialer()
			conn, _, err = dialer.DialContext(t.Context(), url, nil)
			if conn != nil {
				_ = conn.Close()
			}
			check(err)
			worker, err := PrepareFtpWorkerConfig(url, settings.CaCert)
			require.NoError(t, err)
			fc := newTLSFtpClient(t, srv, FtpConfigData{CaCertPEM: worker.CaCertPEM, SkipSSLVerify: !settings.SSLVerify})
			check(dialFtp(fc))
		})
	}
}
