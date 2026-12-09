package utils

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/version"
	"github.com/rs/zerolog/log"
)

const (
	AlpamonPackageBaseURL = "https://packages.alpacax.com/alpamon"
	maxReleasePointerSize = 1 << 20
)

var (
	pattern          = regexp.MustCompile(`[^\w@%+=:,./-]`)
	stableReleaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
)

func JoinPath(base string, paths ...string) string {
	fullURL, err := url.JoinPath(base, paths...)
	if err != nil {
		log.Error().Err(err).Msg("Failed to join path.")
		return ""
	}

	return fullURL
}

func IsSuccessStatusCode(code int) bool {
	return code/100 == 2
}

// ScanBlock is a utility function that can be used to scan through text files
// that chunk using two-lined separators.
//
// Based on a function from the Datadog Agent.
// Original source: https://github.com/DataDog/datadog-agent
// License: Apache-2.0 license
func ScanBlock(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	if i := bytes.Index(data, []byte("\n\n")); i >= 0 {
		return i + 2, data[:i], nil
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func GetEnvOrDefault(envVar, defaultValue string) string {
	value := os.Getenv(envVar)
	if value == "" {
		return defaultValue
	}
	return value
}

func Quote(s string) string {
	if len(s) == 0 {
		return "''"
	}

	if pattern.MatchString(s) {
		return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
	}

	return s
}

func GetSystemUser(username string) (*user.User, error) {
	currentUID := os.Getuid()

	// If Alpamon is not running as root or username is not specified, use the current user
	if currentUID != 0 || username == "" {
		usr, err := user.Current()
		if err != nil {
			return nil, fmt.Errorf("failed to get current user: %w", err)
		}
		return usr, nil
	}

	usr, err := user.Lookup(username)
	if err != nil {
		return nil, fmt.Errorf("failed to lookup specified user: %w", err)
	}
	return usr, nil
}

// GetLatestVersion returns the package host's latest stable tag and its
// manifest digest. Both are empty if the pointer cannot be read or validated.
func GetLatestVersion(proxyURL string) (tag, checksumsSHA256 string) {
	req, err := http.NewRequest(http.MethodGet, AlpamonPackageBaseURL+"/latest.json", nil)
	if err != nil {
		return "", ""
	}
	req.Header.Set("User-Agent", GetUserAgent("alpamon"))

	client := NewVersionLookupClient(proxyURL)
	if client.Transport != nil {
		defer client.CloseIdleConnections()
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", ""
	}
	return parseReleasePointer(resp.Body)
}

func parseReleasePointer(body io.Reader) (tag, checksumsSHA256 string) {
	data, err := io.ReadAll(io.LimitReader(body, maxReleasePointerSize+1))
	if err != nil || len(data) > maxReleasePointerSize {
		return "", ""
	}
	var release struct {
		TagName         string `json:"tag_name"`
		ChecksumsSHA256 string `json:"checksums_sha256"`
	}
	if err := json.Unmarshal(data, &release); err != nil || !IsStableReleaseTag(release.TagName) {
		return "", ""
	}
	digest, err := hex.DecodeString(release.ChecksumsSHA256)
	if err != nil || len(digest) != sha256.Size {
		return "", ""
	}
	return release.TagName, strings.ToLower(release.ChecksumsSHA256)
}

// IsStableReleaseTag reports whether tag has the package host's stable tag format.
func IsStableReleaseTag(tag string) bool {
	return stableReleaseTag.MatchString(tag)
}

// NewVersionLookupClient builds the HTTP client for the release pointer.
func NewVersionLookupClient(proxyURL string) *http.Client {
	return NewPackageClient(proxyURL, 10*time.Second)
}

// NewPackageClient scopes an explicit proxy to package requests. With an empty
// proxyURL, the default transport uses the process proxy environment.
func NewPackageClient(proxyURL string, timeout time.Duration) *http.Client {
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return fmt.Errorf("package redirect must use HTTPS")
			}
			return nil
		},
	}
	if proxyURL == "" {
		return client
	}
	parsed, err := url.Parse(proxyURL)
	if err != nil || parsed.Host == "" {
		// Don't log the raw value: proxy URLs may embed credentials (user:pass@).
		log.Warn().Msg("Invalid package proxy URL; using default transport for package requests.")
		return client
	}
	// Clone the default transport so its settings (timeouts, TLS, HTTP/2)
	// carry over, instead of a bare &http.Transport{} that also leaks its
	// keep-alive connections. Safe assertion: instrumentation may swap
	// http.DefaultTransport for a different RoundTripper.
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.Proxy = http.ProxyURL(parsed)
	client.Transport = transport
	return client
}

func GetUserAgent(name string) string {
	return fmt.Sprintf("%s/%s", name, version.Version)
}

func LookUpUID(username string) (int, error) {
	if username == "" {
		return -1, nil
	}

	usr, err := user.Lookup(username)
	if err != nil {
		return 0, err
	}

	return strconv.Atoi(usr.Uid)
}

func LookUpGID(groupname string) (int, error) {
	if groupname == "" {
		return -1, nil
	}

	group, err := user.LookupGroup(groupname)
	if err != nil {
		return 0, err
	}

	return strconv.Atoi(group.Gid)
}
