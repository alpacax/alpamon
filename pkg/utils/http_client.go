package utils

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/rs/zerolog/log"
)

// Idle pool settings for the session transport and NewHTTPClient.
const (
	// Covers the reporter threads and collector workers posting to Alpacon, plus downloads.
	maxIdleConnsPerHost = 16
	// Kept below the 60s and 75s idle timeouts ALB and nginx default to, since Go does not retry a POST the server cut off.
	idleConnTimeout = 55 * time.Second
)

var (
	transportMu     sync.Mutex
	sharedTransport *http.Transport
)

// NewHTTPClient returns a new client over one shared transport.
// A transport whose CA file failed to load or parse is not shared, so the next call retries the read.
func NewHTTPClient() *http.Client {
	return &http.Client{Transport: transport()}
}

func transport() *http.Transport {
	transportMu.Lock()
	defer transportMu.Unlock()
	if sharedTransport != nil {
		return sharedTransport
	}
	t, err := NewTransport()
	if err != nil {
		log.Error().Err(err).Msg("Failed to load the CA certificate.")
		return t
	}
	sharedTransport = t
	return t
}

// NewTransport builds a transport from the TLS settings. When the CA file cannot be
// read or holds no PEM certificate, it returns the error with a transport that trusts no CA.
// It honors HTTPS_PROXY, HTTP_PROXY and NO_PROXY; with none of them set it dials directly.
func NewTransport() (*http.Transport, error) {
	tlsConfig, err := NewTLSConfig(config.GlobalSettings.SSLVerify, config.GlobalSettings.CaCert)
	return &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     tlsConfig,
		MaxIdleConnsPerHost: maxIdleConnsPerHost,
		IdleConnTimeout:     idleConnTimeout,
	}, err
}

// NewTLSConfig replaces system roots when a bundle is configured. A failed
// load leaves an empty pool so even a caller retaining the config fails closed.
func NewTLSConfig(verify bool, caCert string) (*tls.Config, error) {
	if !verify || caCert == "" {
		return &tls.Config{InsecureSkipVerify: !verify}, nil
	}
	data, err := ReadCABundle(caCert, 0)
	if err != nil {
		return &tls.Config{RootCAs: x509.NewCertPool()}, err
	}
	return NewTLSConfigFromPEM(data)
}

// ReadCABundle reads a regular file from one open handle. A zero limit
// preserves the configured client bundle size.
func ReadCABundle(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("CA bundle is not a regular file")
	}
	if limit == 0 {
		limit = info.Size()
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("CA bundle exceeds size limit")
	}
	return data, nil
}

var ErrNoPEMCertificates = errors.New("no PEM certificate found in the CA file")

// NewTLSConfigFromPEM verifies against only the supplied certificates.
func NewTLSConfigFromPEM(data []byte) (*tls.Config, error) {
	cfg := &tls.Config{RootCAs: x509.NewCertPool()}
	if !cfg.RootCAs.AppendCertsFromPEM(data) {
		return cfg, ErrNoPEMCertificates
	}
	return cfg, nil
}

// WithoutKeepAlives returns a copy of rt that opens a fresh connection per request.
// Go never retries a streamed upload, so it must not land on an idle connection the server just closed.
func WithoutKeepAlives(rt http.RoundTripper) http.RoundTripper {
	if rt == nil {
		rt = http.DefaultTransport
	}
	t, ok := rt.(*http.Transport)
	if !ok {
		return rt
	}
	t = t.Clone()
	t.DisableKeepAlives = true
	return t
}

// putMaxResponseSize caps response bodies for Put. Read putMaxResponseSize+1
// bytes so an over-cap response can be detected explicitly instead of silently
// truncating (which would hide server error details).
const putMaxResponseSize = 1 << 20 // 1 MiB

// Put issues a PUT request using the caller's context. Pass contentLength=-1 to force chunked transfer.
//
// codeql[go/request-forgery]: Intentional - HTTP client for admin-specified URLs
func Put(ctx context.Context, url string, body io.Reader, contentLength int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, body) // lgtm[go/request-forgery]
	if err != nil {
		return nil, 0, err
	}
	// Overwrite unconditionally: http.NewRequest auto-fills ContentLength for
	// bytes/strings readers, which would defeat a caller's -1 chunked opt-in.
	req.ContentLength = contentLength

	client := &http.Client{Transport: WithoutKeepAlives(transport())}

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, HostOnlyURLError(err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, putMaxResponseSize+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if int64(len(respBody)) > putMaxResponseSize {
		return nil, resp.StatusCode, fmt.Errorf("PUT response too large (>%d bytes)", putMaxResponseSize)
	}

	return respBody, resp.StatusCode, nil
}

// ParseRetryAfter reads a Retry-After value in either form RFC 9110 allows,
// delay-seconds or an HTTP date. It returns zero when the header is absent or
// unusable, and caps the result at maxWait.
func ParseRetryAfter(value string, now time.Time, maxWait time.Duration) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	var d time.Duration
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds <= 0 {
			return 0
		}
		if seconds > int64(maxWait/time.Second) {
			return maxWait
		}
		d = time.Duration(seconds) * time.Second
	} else if at, err := http.ParseTime(value); err == nil {
		d = at.Sub(now)
	}
	if d <= 0 {
		return 0
	}
	return min(d, maxWait)
}
