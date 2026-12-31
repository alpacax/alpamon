package utils

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsServerURL(t *testing.T) {
	server, err := url.Parse("https://console.example.com:8443")
	require.NoError(t, err)

	tests := []struct {
		raw  string
		want bool
	}{
		{raw: "https://console.example.com:8443/api/", want: true},
		{raw: "https://CONSOLE.example.com:8443/api/", want: true},
		{raw: "https://console.example.com/api/", want: false},
		{raw: "https://console.example.com:9443/api/", want: false},
		{raw: "http://console.example.com:8443/api/", want: false},
		{raw: "https://files.console.example.com:8443/api/", want: false},
		{raw: "https://other.example.com:8443/api/", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			u, err := url.Parse(tc.raw)
			require.NoError(t, err)
			assert.Equal(t, tc.want, IsServerURL(u, server))
		})
	}
}

func TestServerOnlyAuthorization(t *testing.T) {
	server, err := url.Parse("https://console.example.com")
	require.NoError(t, err)
	check := ServerOnlyAuthorization(server)

	tests := []struct {
		name     string
		dest     string
		wantAuth bool
	}{
		{name: "same server keeps the key", dest: "https://console.example.com/api/next/", wantAuth: true},
		{name: "another port drops the key", dest: "https://console.example.com:8443/api/", wantAuth: false},
		{name: "subdomain drops the key", dest: "https://files.console.example.com/api/", wantAuth: false},
		{name: "plain http drops the key", dest: "http://console.example.com/api/", wantAuth: false},
		{name: "other host drops the key", dest: "https://other.example.com/api/", wantAuth: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.dest, nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "key")

			require.NoError(t, check(req, []*http.Request{{}}))
			assert.Equal(t, tc.wantAuth, req.Header.Get("Authorization") != "")
		})
	}

	t.Run("stops after 10 redirects", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://console.example.com/", nil)
		require.NoError(t, err)
		assert.Error(t, check(req, make([]*http.Request, 10)))
	})
}

func TestOriginOnlyAuthorization(t *testing.T) {
	origin, err := http.NewRequest(http.MethodGet, "https://console.example.com/api/", nil)
	require.NoError(t, err)

	tests := []struct {
		dest     string
		wantAuth bool
	}{
		{dest: "https://console.example.com/api/next/", wantAuth: true},
		{dest: "https://console.example.com:8443/api/", wantAuth: false},
		{dest: "http://console.example.com/api/", wantAuth: false},
	}
	for _, tc := range tests {
		t.Run(tc.dest, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.dest, nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "key")

			require.NoError(t, OriginOnlyAuthorization(req, []*http.Request{origin}))
			assert.Equal(t, tc.wantAuth, req.Header.Get("Authorization") != "")
		})
	}

	req, err := http.NewRequest(http.MethodGet, "https://console.example.com/", nil)
	require.NoError(t, err)
	via := make([]*http.Request, 10)
	via[0] = origin
	assert.Error(t, OriginOnlyAuthorization(req, via))
}

func TestHostOnlyURLError(t *testing.T) {
	for _, location := range []string{
		"https://storage.example:port/secret-path?sig=secret-sig",
		"ftp://storage.example/secret-path?sig=secret-sig",
		"https://storage.example/secret-path?sig=secret-sig\x01",
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if assert.NoError(t, err) {
				_, _ = io.WriteString(conn, "HTTP/1.1 302 Found\r\nLocation: "+location+"\r\n\r\n")
				_ = conn.Close()
			}
		}))
		t.Cleanup(server.Close)
		_, err := server.Client().Get(server.URL + "/secret-path?sig=secret-sig")
		require.Error(t, err)
		err = HostOnlyURLError(err)
		assert.Contains(t, err.Error(), "Get ")
		assert.NotContains(t, err.Error(), "secret")
	}
	err := errors.New("another error")
	assert.Same(t, err, HostOnlyURLError(err))
}

func TestDownloadFailure(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	idle := errors.New("no progress")
	ended, end := context.WithCancelCause(t.Context())
	end(idle)
	for name, tc := range map[string]struct {
		ctx  context.Context
		err  error
		want string
	}{
		"network":            {t.Context(), refused, refused.Error()},
		"broken connection":  {t.Context(), fmt.Errorf("net/http: HTTP/1.x transport connection broken: %w", io.ErrUnexpectedEOF), "net/http: HTTP/1.x transport connection broken: unexpected EOF"},
		"certificate":        {t.Context(), &tls.CertificateVerificationError{Err: errors.New("x509: unknown")}, "tls: failed to verify certificate: x509: unknown"},
		"proxy":              {t.Context(), errors.New("Proxy Authentication Required"), "Proxy Authentication Required"},
		"redirects":          {t.Context(), errRedirects, "stopped after 10 redirects"},
		"timeout":            {t.Context(), context.DeadlineExceeded, "context deadline exceeded"},
		"end of the command": {ended, idle, "no progress"},
		"unknown":            {t.Context(), errors.New("secret"), errReply.Error()},
		"unknown at the end": {ended, errors.New("secret"), errReply.Error()},
		"wrapped address":    {t.Context(), fmt.Errorf("secret: %w", &url.Error{Op: "parse", URL: "secret", Err: refused}), errReply.Error()},
		"wrapped network":    {t.Context(), fmt.Errorf("secret: %w", refused), refused.Error()},
	} {
		assert.EqualError(t, DownloadFailure(tc.ctx, tc.err), tc.want, name)
	}
}
