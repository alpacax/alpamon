package file

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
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

func testTimedDownload(t *testing.T, delays []time.Duration, stall bool, elapsed time.Duration, timeout string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "download")
	synctest.Test(t, func(t *testing.T) {
		h := NewFileHandler(nil, nil)
		h.demote = func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error) { return nil, nil }
		h.transport = transferRoundTripper(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(&timedTransferBody{ctx: req.Context(), delays: delays, stall: stall}),
				ContentLength: -1,
			}, nil
		})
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
