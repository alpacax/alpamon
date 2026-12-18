package file

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/testutil"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type transferRoundTripper func(*http.Request) (*http.Response, error)

func (f transferRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type timedTransferBody struct {
	ctx    context.Context
	delays []time.Duration
	stall  bool
}

func (b *timedTransferBody) Read(p []byte) (int, error) {
	if len(b.delays) == 0 {
		if !b.stall {
			return 0, io.EOF
		}
		<-b.ctx.Done()
		return 0, b.ctx.Err()
	}
	timer := time.NewTimer(b.delays[0])
	defer timer.Stop()
	select {
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	case <-timer.C:
		b.delays = b.delays[1:]
		p[0] = 'x'
		return 1, nil
	}
}

type uploadBytes struct {
	read atomic.Int64
}

func (r *uploadBytes) Read(p []byte) (int, error) {
	r.read.Add(int64(len(p)))
	return len(p), nil
}

func TestDownloadTimesOutOneMinuteAfterTheLastByte(t *testing.T) {
	testTimedDownload(t, []time.Duration{5 * time.Second, 40 * time.Second}, true,
		105*time.Second, "Command timed out after 1m0s")
}

func TestDownloadTimesOutWhenNoBytesArrive(t *testing.T) {
	testTimedDownload(t, nil, true, time.Minute, "Command timed out after 1m0s")
}

func TestTransferProgressSurvivesContextWrapping(t *testing.T) {
	type testKey struct{}
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := newIdleWatchdog(t.Context(), time.Minute)
		defer stop()
		wrapped := context.WithValue(ctx, testKey{}, "test")
		start := time.Now()

		<-time.After(45 * time.Second)
		require.NoError(t, copyTransfer(wrapped, io.Discard, strings.NewReader("progress")))
		<-ctx.Done()

		assert.ErrorIs(t, context.Cause(ctx), errFileIdle)
		assert.Equal(t, 105*time.Second, time.Since(start))
	})
}

func TestDownloadContinuesPastTenMinutesWhileBytesMove(t *testing.T) {
	delays := make([]time.Duration, 13)
	for i := range delays {
		delays[i] = 50 * time.Second
	}
	testTimedDownload(t, delays, false, 650*time.Second, "")
}

func TestDownloadHitsTheOneHourCeilingWhileBytesMove(t *testing.T) {
	delays := make([]time.Duration, 100)
	for i := range delays {
		delays[i] = 49 * time.Second
	}
	testTimedDownload(t, delays, false, time.Hour, "Command timed out after 1h0m0s")
}

func TestIdleTimeoutCancelsPutWhenTheServerStopsReading(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// Acknowledge the first byte, then leave the rest unread to fill the socket.
		_, err := io.CopyN(io.Discard, r.Body, 1)
		if err == nil {
			close(started)
		}
		<-release
	}))
	defer server.Close()
	defer close(release)
	// Bound the test even if the PUT stops passing its context to net/http.
	guard := time.AfterFunc(10*time.Second, server.CloseClientConnections)
	defer guard.Stop()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	watchdog, stop := newIdleWatchdog(ctx, time.Second)
	defer stop()

	const size = 1 << 30
	source := &uploadBytes{}
	h := NewFileHandler(nil, nil)
	_, err := h.fileUpload(watchdog, &common.CommandArgs{UseBlob: true, Content: server.URL},
		io.NopCloser(io.LimitReader(source, size)), size, "large.bin", false)

	require.ErrorIs(t, err, errFileIdle)
	require.ErrorIs(t, context.Cause(watchdog), errFileIdle)
	select {
	case <-started:
	default:
		t.Fatal("server did not start reading the PUT")
	}
	assert.Positive(t, source.read.Load())
	assert.Less(t, source.read.Load(), int64(size), "the socket blocked before the upload body was consumed")
}

func TestMultipartResponseWaitUsesTheCommandDeadline(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
		limit bool
	}{
		{name: "response after one minute", delay: 70 * time.Second},
		{name: "no response before the ceiling", delay: 2 * time.Hour, limit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const payload = "upload contents"
			path := filepath.Join(testutil.CanonicalTempDir(t), "source.txt")
			require.NoError(t, os.WriteFile(path, []byte(payload), 0600))
			synctest.Test(t, func(t *testing.T) {
				transport := transferRoundTripper(func(req *http.Request) (*http.Response, error) {
					defer func() { _ = req.Body.Close() }()
					body, err := io.ReadAll(req.Body)
					require.NoError(t, err)
					assert.Contains(t, string(body), payload)
					// Report the same transport event as net/http after writing the body.
					if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.WroteRequest != nil {
						trace.WroteRequest(httptrace.WroteRequestInfo{})
					}
					timer := time.NewTimer(tc.delay)
					defer timer.Stop()
					select {
					case <-req.Context().Done():
						return nil, req.Context().Err()
					case <-timer.C:
						return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
					}
				})
				session := &scheduler.Session{BaseURL: "https://example.test", Client: &http.Client{Transport: transport}}
				h := NewFileHandler(nil, session)
				h.demote = func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error) { return nil, nil }
				start := time.Now()
				code, message, err := h.Execute(t.Context(), common.Upload.String(), &common.CommandArgs{
					Content: "/upload", Paths: []string{utils.ToWirePath(path)},
				})
				if tc.limit {
					assert.ErrorIs(t, err, context.DeadlineExceeded)
					assert.Equal(t, common.TimeoutExitCode, code)
					assert.Equal(t, "Command timed out after 1h0m0s", message)
					assert.Equal(t, time.Hour, time.Since(start))
				} else {
					require.NoError(t, err)
					assert.Zero(t, code)
					assert.Equal(t, tc.delay, time.Since(start))
				}
			})
		})
	}
}

func testTimedDownload(t *testing.T, delays []time.Duration, stall bool, elapsed time.Duration, timeout string) {
	t.Helper()
	path := filepath.Join(testutil.CanonicalTempDir(t), "download")
	synctest.Test(t, func(t *testing.T) {
		h := NewFileHandler(nil, nil)
		h.demote = func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error) { return nil, nil }
		stubFileHTTPTransport(t, transferRoundTripper(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(&timedTransferBody{ctx: req.Context(), delays: delays, stall: stall}),
				ContentLength: -1,
			}, nil
		}))
		start := time.Now()
		code, message, err := h.Execute(t.Context(), common.Download.String(), &common.CommandArgs{
			Type: "url", Content: "https://example.test/file", Path: utils.ToWirePath(path),
		})
		if timeout != "" {
			assert.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, common.TimeoutExitCode, code)
			assert.Equal(t, timeout, message)
			_, statErr := os.Stat(path)
			assert.ErrorIs(t, statErr, os.ErrNotExist)
		} else {
			require.NoError(t, err)
			assert.Zero(t, code)
			data, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			assert.Len(t, data, len(delays))
		}
		assert.Equal(t, elapsed, time.Since(start))
	})
}

func stubFileHTTPTransport(t *testing.T, transport http.RoundTripper) {
	t.Helper()
	original := fileHTTPClient
	t.Cleanup(func() { fileHTTPClient = original })
	fileHTTPClient = func() *http.Client {
		return &http.Client{Transport: transport}
	}
}
