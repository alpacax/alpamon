package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/testutil"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeTestArchive writes archive into a fresh temporary directory and returns
// the archive path together with the extraction destination beside it.
func writeTestArchive(t *testing.T, archive []byte) (archivePath, destPath string) {
	t.Helper()
	dir := t.TempDir()
	archivePath = filepath.Join(dir, "test.tar.gz")
	require.NoError(t, os.WriteFile(archivePath, archive, 0644))
	return archivePath, filepath.Join(dir, "extracted")
}

// createTestArchive creates a tar.gz archive containing a fake alpamon binary.
func createTestArchive(t *testing.T, binaryContent []byte) []byte {
	t.Helper()
	return createTestArchiveNamed(t, binaryName, binaryContent)
}

// createTestArchiveNamed creates a tar.gz archive containing a single
// file with the given name. Used to test both Unix-style "alpamon"
// and Windows-style "alpamon.exe" archive entries.
func createTestArchiveNamed(t *testing.T, entryName string, binaryContent []byte) []byte {
	t.Helper()
	var archive bytes.Buffer
	gw := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gw)

	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: entryName,
		Mode: 0755,
		Size: int64(len(binaryContent)),
	}))
	_, err := tw.Write(binaryContent)
	require.NoError(t, err)

	// Both Close calls flush, so a failure here means a truncated archive.
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return archive.Bytes()
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func TestArchiveFilename(t *testing.T) {
	assert.Equal(t, fmt.Sprintf("alpamon-1.2.3-%s-%s.tar.gz", runtime.GOOS, runtime.GOARCH), archiveFilename("v1.2.3"))
}

func TestChecksumURL(t *testing.T) {
	assert.Equal(t,
		"https://github.com/alpacax/alpamon/releases/download/v1.2.3/alpamon-1.2.3-checksums.sha256",
		checksumURL(defaultReleaseBaseURL, "v1.2.3"))
}

func TestDownloadFile(t *testing.T) {
	content := []byte("test binary content")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(content)
	}))
	defer server.Close()

	destPath := filepath.Join(t.TempDir(), "downloaded")
	require.NoError(t, downloadFileWith(t.Context(), server.Client(), server.URL, destPath))

	got, err := os.ReadFile(destPath)
	require.NoError(t, err)
	assert.Equal(t, string(content), string(got))

	// Verify file permissions are restrictive (Unix only: Windows doesn't enforce Unix perms)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(destPath)
		require.NoError(t, err)
		assert.Zero(t, info.Mode().Perm()&0077,
			"downloaded file should not be group/world accessible, got %o", info.Mode().Perm())
	}
}

func TestDownloadFile_NotFound(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()

	destPath := filepath.Join(t.TempDir(), "downloaded")
	err := downloadFileWith(t.Context(), server.Client(), server.URL, destPath)
	assert.ErrorContains(t, err, "404")
}

func TestDownloadFile_Oversize(t *testing.T) {
	// Server streams more than maxArchiveSize without Content-Length
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Write maxArchiveSize+1 bytes in chunks to avoid setting Content-Length
		chunk := make([]byte, 32*1024)
		remaining := int64(maxArchiveSize) + 1
		for remaining > 0 {
			n := min(int64(len(chunk)), remaining)
			_, _ = w.Write(chunk[:n])
			remaining -= n
		}
	}))
	defer server.Close()

	destPath := filepath.Join(t.TempDir(), "downloaded")
	err := downloadFileWith(t.Context(), server.Client(), server.URL, destPath)
	assert.ErrorContains(t, err, "too large")
}

func TestDownloadFile_ContextCancelled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Slow server that never finishes
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	destPath := filepath.Join(t.TempDir(), "downloaded")
	assert.Error(t, downloadFileWith(ctx, server.Client(), server.URL, destPath), "expected error for cancelled context")
}

func TestDownloadReleaseVerification(t *testing.T) {
	const tag = "v1.0.0"
	const archive = "archive content"
	name := archiveFilename(tag)
	line := fmt.Sprintf("%s  %s\n", sha256Hex([]byte(archive)), name)
	pointerDigest := sha256Hex([]byte(line))
	changedArchive := fmt.Sprintf("%s  %s\n", sha256Hex([]byte("other bytes")), name)
	differentFilename := fmt.Sprintf("%s  other-%s\n", sha256Hex([]byte(archive)), name)
	malformedEntry := "abcd  " + name + "\n"

	tests := []struct {
		name           string
		manifest       string
		pointerDigest  string
		wantErr        string
		wantNoRequests bool
		wantArchive    bool
	}{
		{name: "pointer", manifest: line, pointerDigest: pointerDigest, wantArchive: true},
		{name: "missing pointer digest", manifest: line, wantErr: "invalid release pointer digest", wantNoRequests: true},
		{name: "short pointer digest", manifest: line, pointerDigest: pointerDigest[:62], wantErr: "invalid release pointer digest", wantNoRequests: true},
		{name: "uppercase pointer digest", manifest: line, pointerDigest: strings.ToUpper(pointerDigest), wantErr: "invalid release pointer digest", wantNoRequests: true},
		{name: "non-hex pointer digest", manifest: line, pointerDigest: strings.Repeat("g", 64), wantErr: "invalid release pointer digest", wantNoRequests: true},
		{name: "changed manifest", manifest: line + "\n", pointerDigest: pointerDigest, wantErr: "checksums digest does not match the release pointer"},
		{name: "changed archive", manifest: changedArchive, pointerDigest: sha256Hex([]byte(changedArchive)), wantErr: "archive checksum mismatch", wantArchive: true},
		{name: "duplicate entry", manifest: line + line, pointerDigest: sha256Hex([]byte(line + line)), wantErr: "more than once"},
		{name: "different filename", manifest: differentFilename, pointerDigest: sha256Hex([]byte(differentFilename)), wantErr: "no entry"},
		{name: "malformed digest", manifest: malformedEntry, pointerDigest: sha256Hex([]byte(malformedEntry)), wantErr: "not a SHA-256 digest"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requested, archiveRequested atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requested.Store(true)
				switch r.URL.Path {
				case "/v1.0.0/alpamon-1.0.0-checksums.sha256":
					_, _ = io.WriteString(w, tt.manifest)
				case "/" + tag + "/" + name:
					archiveRequested.Store(true)
					_, _ = io.WriteString(w, archive)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			opts := Options{BaseURL: server.URL, ChecksumsSHA256: tt.pointerDigest}
			path, err := downloadRelease(t.Context(), tag, opts, t.TempDir())
			assert.Equal(t, !tt.wantNoRequests, requested.Load(), "unexpected download request state")
			assert.Equal(t, tt.wantArchive, archiveRequested.Load())
			if tt.wantErr == "" {
				require.NoError(t, err)
				got, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, archive, string(got))
			} else {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Empty(t, path)
			}
		})
	}
}

func TestReleaseDownloadsScopePackageProxy(t *testing.T) {
	const tag = "v2.11.0"
	const archive = "archive content"
	const pointerPath = "/alpamon/latest.json"
	const manifestPath = "/alpamon/releases/v2.11.0/alpamon-2.11.0-checksums.sha256"
	archivePath := "/alpamon/releases/" + tag + "/" + archiveFilename(tag)
	manifest := fmt.Sprintf("%s  %s\n", sha256Hex([]byte(archive)), archiveFilename(tag))
	digest := sha256Hex([]byte(manifest))
	pointerDigest := digest
	var mu sync.Mutex
	var proxiedPaths, directPaths []string
	pointer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		proxiedPaths = append(proxiedPaths, r.URL.Path)
		digest := pointerDigest
		mu.Unlock()
		if r.URL.Path != pointerPath {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprintf(w, `{"tag_name":%q,"checksums_sha256":%q}`, tag, digest)
	}))
	defer pointer.Close()

	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		directPaths = append(directPaths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case manifestPath:
			_, _ = io.WriteString(w, manifest)
		case archivePath:
			_, _ = io.WriteString(w, archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer source.Close()

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "packages.alpacax.com:443" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		remote, err := (&net.Dialer{Timeout: time.Second}).DialContext(r.Context(), "tcp", pointer.Listener.Addr().String())
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = remote.Close() }()
		client, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = client.Close() }()
		if _, err := buf.WriteString("HTTP/1.1 200 OK\r\n\r\n"); err != nil {
			return
		}
		if err := buf.Flush(); err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(remote, buf)
			_ = remote.Close()
		}()
		_, _ = io.Copy(client, remote)
	}))
	defer proxy.Close()

	originalTransport := http.DefaultTransport
	transport := source.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch addr {
		case "packages.alpacax.com:443":
			addr = source.Listener.Addr().String()
		case proxy.Listener.Addr().String():
		default:
			return nil, fmt.Errorf("unexpected release test address %s", addr)
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, addr)
	}
	http.DefaultTransport = transport
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		http.DefaultTransport = originalTransport
	})

	t.Run("matching pointer", func(t *testing.T) {
		gotTag, gotDigest := utils.GetLatestVersion(proxy.URL)
		require.Equal(t, tag, gotTag)
		require.Equal(t, digest, gotDigest)
		_, err := downloadRelease(t.Context(), gotTag, Options{ChecksumsSHA256: gotDigest}, t.TempDir())
		mu.Lock()
		assert.Equal(t, []string{pointerPath}, proxiedPaths)
		assert.Equal(t, []string{manifestPath, archivePath}, directPaths)
		mu.Unlock()
		require.NoError(t, err)
	})

	t.Run("mismatched pointer", func(t *testing.T) {
		otherDigest := sha256Hex([]byte(manifest + "\n"))
		mu.Lock()
		pointerDigest, proxiedPaths, directPaths = otherDigest, nil, nil
		mu.Unlock()

		dir := t.TempDir()
		currentPath := filepath.Join(dir, "current-alpamon")
		const installed = "existing Alpamon binary"
		require.NoError(t, os.WriteFile(currentPath, []byte(installed), 0600))
		lockPath := UpgradeLockPath
		UpgradeLockPath = filepath.Join(dir, "upgrade.lock")
		t.Cleanup(func() {
			ReleaseSelfUpdateLatch()
			UpgradeLockPath = lockPath
		})

		gotTag, gotDigest := utils.GetLatestVersion(proxy.URL)
		require.Equal(t, tag, gotTag)
		require.Equal(t, otherDigest, gotDigest)
		err := SelfUpdate(t.Context(), gotTag, Options{ChecksumsSHA256: gotDigest, binaryPath: currentPath})
		mu.Lock()
		assert.Equal(t, []string{pointerPath}, proxiedPaths)
		assert.Equal(t, []string{manifestPath}, directPaths)
		mu.Unlock()
		require.ErrorContains(t, err, "checksums digest does not match the release pointer")
		current, err := os.ReadFile(currentPath)
		require.NoError(t, err)
		assert.Equal(t, installed, string(current))
	})
}

func TestExtractBinary(t *testing.T) {
	binaryContent := []byte("#!/bin/sh\necho hello")
	archive := createTestArchive(t, binaryContent)

	archivePath, destPath := writeTestArchive(t, archive)
	require.NoError(t, extractBinary(archivePath, destPath))

	got, err := os.ReadFile(destPath)
	require.NoError(t, err)
	assert.Equal(t, string(binaryContent), string(got))

	info, err := os.Stat(destPath)
	require.NoError(t, err, "failed to stat extracted binary")
	if runtime.GOOS != "windows" {
		assert.NotZero(t, info.Mode()&0111, "extracted binary should be executable")
	}
}

func TestExtractBinary_WindowsExe(t *testing.T) {
	// goreleaser appends ".exe" to the binary name on Windows; the
	// extractor must recognise that entry too. Regression guard for
	// isAlpamonBinary.
	binaryContent := []byte("fake pe binary")
	archive := createTestArchiveNamed(t, "alpamon.exe", binaryContent)

	archivePath, destPath := writeTestArchive(t, archive)
	require.NoError(t, extractBinary(archivePath, destPath), "extractBinary() must accept an alpamon.exe entry")

	got, err := os.ReadFile(destPath)
	require.NoError(t, err)
	assert.Equal(t, string(binaryContent), string(got))
}

func TestExtractBinary_NotFound(t *testing.T) {
	// Archive whose only entry is not the alpamon binary.
	archive := createTestArchiveNamed(t, "not-alpamon", []byte("hello"))

	archivePath, destPath := writeTestArchive(t, archive)

	err := extractBinary(archivePath, destPath)
	assert.ErrorContains(t, err, "not found in archive")
}

func TestReplaceBinary(t *testing.T) {
	tempDir := t.TempDir()

	currentPath := filepath.Join(tempDir, "alpamon")
	require.NoError(t, os.WriteFile(currentPath, []byte("old"), 0755))

	newPath := filepath.Join(tempDir, "alpamon-new")
	require.NoError(t, os.WriteFile(newPath, []byte("new"), 0755))

	require.NoError(t, replaceBinary(newPath, currentPath))

	got, err := os.ReadFile(currentPath)
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))

	info, err := os.Stat(currentPath)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0755), info.Mode().Perm())
	}

	testutil.AssertGone(t, currentPath+".new", "staged file should be cleaned up")

	// Backup should be removed on success
	testutil.AssertGone(t, currentPath+".bak", "backup file should be cleaned up on success")
}

func TestSelfUpdate_InvalidVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
	}{
		{"path traversal", "../../../etc/passwd"},
		{"empty", ""},
		{"no v prefix", "1.2.3"},
		{"shell injection", "v1.0.0; rm -rf /"},
		{"url encoded", "v1.0.0%2F..%2F.."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := SelfUpdate(context.Background(), tt.version, Options{})
			assert.ErrorContains(t, err, "invalid version format")
		})
	}
}

func TestSelfUpdate_AlreadyInProgress(t *testing.T) {
	require.True(t, selfUpdateInFlight.CompareAndSwap(false, true), "in-flight flag unexpectedly set before test")
	defer selfUpdateInFlight.Store(false)

	err := SelfUpdate(context.Background(), "v1.0.0", Options{})
	assert.ErrorIs(t, err, ErrSelfUpdateInProgress)
}

func TestSelfUpdate_InFlightFlagResets(t *testing.T) {
	// A failed run (invalid version) must clear the flag for the next call.
	require.Error(t, SelfUpdate(context.Background(), "not-a-version", Options{}), "expected error for invalid version")
	assert.False(t, selfUpdateInFlight.Load(), "in-flight flag not reset after failed SelfUpdate returned")
}

func TestReleaseSelfUpdateLatch(t *testing.T) {
	require.True(t, selfUpdateInFlight.CompareAndSwap(false, true), "in-flight flag unexpectedly set before test")
	defer selfUpdateInFlight.Store(false)

	ReleaseSelfUpdateLatch()
	assert.False(t, selfUpdateInFlight.Load(), "ReleaseSelfUpdateLatch did not clear the latch")
}

func TestIsMachO(t *testing.T) {
	tests := []struct {
		name  string
		magic []byte
		want  bool
	}{
		{"big-endian 32-bit", []byte{0xFE, 0xED, 0xFA, 0xCE}, true},
		{"big-endian 64-bit", []byte{0xFE, 0xED, 0xFA, 0xCF}, true},
		{"little-endian 32-bit", []byte{0xCE, 0xFA, 0xED, 0xFE}, true},
		{"little-endian 64-bit", []byte{0xCF, 0xFA, 0xED, 0xFE}, true},
		{"universal fat", []byte{0xCA, 0xFE, 0xBA, 0xBE}, true},
		{"universal fat swapped", []byte{0xBE, 0xBA, 0xFE, 0xCA}, true},
		{"universal fat 64", []byte{0xCA, 0xFE, 0xBA, 0xBF}, true},
		{"universal fat 64 swapped", []byte{0xBF, 0xBA, 0xFE, 0xCA}, true},
		{"invalid", []byte{0x00, 0x00, 0x00, 0x00}, false},
		{"too short", []byte{0xFE, 0xED}, false},
		{"nil", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isMachO(tt.magic), "magic %x", tt.magic)
		})
	}
}

func TestValidateBinaryFormat(t *testing.T) {
	tempDir := t.TempDir()

	// Test with invalid file
	invalidPath := filepath.Join(tempDir, "invalid")
	require.NoError(t, os.WriteFile(invalidPath, []byte("not a binary"), 0755))
	assert.Error(t, validateBinaryFormat(invalidPath), "expected error for invalid binary format")

	// Test with valid binary for the current platform
	var magic []byte
	switch runtime.GOOS {
	case "linux":
		magic = []byte{0x7f, 'E', 'L', 'F'}
	case "darwin":
		magic = []byte{0xcf, 0xfa, 0xed, 0xfe} // 64-bit little-endian Mach-O
	default:
		t.Skipf("validateBinaryFormat not exercised for GOOS=%s", runtime.GOOS)
	}

	validPath := filepath.Join(tempDir, "valid")
	content := append(magic, []byte("dummy")...)
	require.NoError(t, os.WriteFile(validPath, content, 0755))
	assert.NoError(t, validateBinaryFormat(validPath), "expected valid binary format")
}
