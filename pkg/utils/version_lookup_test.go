package utils

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewVersionLookupClient_NoProxy pins the default: without a proxy URL the
// client uses the default transport (nil Transport), which respects the
// process-level proxy environment when present.
func TestNewVersionLookupClient_NoProxy(t *testing.T) {
	client := NewVersionLookupClient("")
	assert.True(t, client.Transport == nil, "expected default transport (nil), got %T", client.Transport)
}

// TestNewVersionLookupClient_WithProxy verifies a per-request transport is
// pinned to the payload-provided proxy, without touching process globals.
func TestNewVersionLookupClient_WithProxy(t *testing.T) {
	client := NewVersionLookupClient("http://proxy.example:3128")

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

// TestNewVersionLookupClient_InvalidProxy verifies an unparsable proxy URL
// falls back to the default transport instead of failing the lookup.
func TestNewVersionLookupClient_InvalidProxy(t *testing.T) {
	for _, invalid := range []string{"http://[::1", "not a url"} {
		client := NewVersionLookupClient(invalid)
		assert.True(t, client.Transport == nil, "proxy %q: expected fallback to default transport (nil), got %T", invalid, client.Transport)
	}
}
