package utils

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewPackageClient_NoProxy(t *testing.T) {
	client := NewPackageClient("", time.Second)
	assert.Nil(t, client.Transport)
}

func TestNewPackageClient_WithProxy(t *testing.T) {
	client := NewPackageClient("http://proxy.example:3128", time.Second)

	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok, "expected *http.Transport, got %T", client.Transport)
	req, err := http.NewRequest(http.MethodGet, AlpamonPackageBaseURL+"/latest.json", nil)
	require.NoError(t, err, "failed to build request")
	proxy, err := transport.Proxy(req)
	require.NoError(t, err, "proxy func returned error")
	if assert.NotNil(t, proxy) {
		assert.Equal(t, "http://proxy.example:3128", proxy.String())
	}
}

func TestParseReleasePointer(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	pointer := func(tag, digest string) string {
		return fmt.Sprintf(`{"tag_name":%q,"checksums_sha256":%q}`, tag, digest)
	}
	valid := pointer("v2.11.0", digest)
	tests := []struct {
		name string
		body string
		tag  string
		hash string
	}{
		{name: "valid", body: valid, tag: "v2.11.0", hash: digest},
		{name: "uppercase hex", body: pointer("v2.11.0", strings.ToUpper(digest)), tag: "v2.11.0", hash: digest},
		{name: "missing prefix", body: pointer("2.11.0", digest)},
		{name: "leading zero", body: pointer("v02.11.0", digest)},
		{name: "prerelease", body: pointer("v2.11.0-rc.1", digest)},
		{name: "path traversal", body: pointer("v2.11.0/../v1.0.0", digest)},
		{name: "missing digest", body: `{"tag_name":"v2.11.0"}`},
		{name: "short digest", body: pointer("v2.11.0", digest[:62])},
		{name: "non-hex digest", body: pointer("v2.11.0", strings.Repeat("z", 64))},
		{name: "malformed JSON", body: valid[:len(valid)-1]},
		{name: "trailing JSON", body: valid + "{}"},
		{name: "oversize", body: valid + strings.Repeat(" ", maxReleasePointerSize)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tag, hash := parseReleasePointer(strings.NewReader(tt.body))
			assert.Equal(t, tt.tag, tag)
			assert.Equal(t, tt.hash, hash)
		})
	}
}

func TestNewPackageClient_RefusesHTTPSDowngrade(t *testing.T) {
	var reachedHTTP atomic.Bool
	insecure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reachedHTTP.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer insecure.Close()

	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, insecure.URL, http.StatusFound)
	}))
	defer secure.Close()

	client := NewPackageClient("", 10*time.Second)
	client.Transport = secure.Client().Transport
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, secure.URL, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	if err == nil {
		require.NoError(t, resp.Body.Close())
	}
	assert.ErrorContains(t, err, "package redirect must use HTTPS")
	assert.False(t, reachedHTTP.Load())
}

func TestNewPackageClient_InvalidProxy(t *testing.T) {
	for _, invalid := range []string{"http://[::1", "not a url"} {
		client := NewPackageClient(invalid, time.Second)
		assert.Nil(t, client.Transport, "proxy %q should fall back to the default transport", invalid)
	}
}
