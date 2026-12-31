package file

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/testutil"
	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPartSize = 1000

// partsServer plays both Alpacon and the store, without a network so that it
// runs inside a synctest bubble.
type partsServer struct {
	t  *testing.T
	mu sync.Mutex

	// calls lists the requests in order, as "start", "sign 2", "put 2",
	// "complete", "abort", "link", "get 0" and "single".
	calls []string
	// answer may replace the response to a call. It gets the call's name and
	// how often it has been made.
	answer func(req *http.Request, call string, count int) (*http.Response, error)

	parts  map[int64][]byte
	signed int
	single []byte
	stats  []map[string]any
	object []byte
	urls   int
}

func (s *partsServer) count(call string) (n int) {
	for _, c := range s.calls {
		if c == call {
			n++
		}
	}
	return n
}

func (s *partsServer) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.Body != nil {
		defer func() { _ = req.Body.Close() }()
	}
	resp, err := s.respond(req)
	if resp != nil {
		resp.Request = req
	}
	return resp, err
}

func (s *partsServer) respond(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
	}
	const api = "/api/webftp/transfer/"
	storage := req.URL.Host == "storage.test"
	if storage {
		assert.Empty(s.t, req.Header.Get("Authorization"), "the agent key left for storage")
	} else {
		assert.Equal(s.t, "agent-key", req.Header.Get("Authorization"))
	}

	var call string
	var respond func() *http.Response
	switch route := req.Method + " " + strings.TrimPrefix(req.URL.Path, api); {
	case req.URL.Path == "/api/events/events/": // the reporters' start
		return answerStatus(http.StatusOK), nil
	case route == "POST stat/":
		var stat map[string]any
		assert.NoError(s.t, json.Unmarshal(body, &stat)) // on the reporter's goroutine
		s.stats = append(s.stats, stat)
		return answerStatus(http.StatusOK), nil
	case route == "POST multipart/":
		var request struct{ Size int64 }
		require.NoError(s.t, json.Unmarshal(body, &request))
		call, respond = "start", func() *http.Response {
			return answerJSON(partsPlan{testPartSize, partCount(request.Size, testPartSize)})
		}
	case route == "POST parts/":
		var request struct {
			Parts []struct {
				Number, Size int64
				SHA256       string
			}
		}
		require.NoError(s.t, json.Unmarshal(body, &request))
		require.Len(s.t, request.Parts, 1)
		part := request.Parts[0]
		call, respond = fmt.Sprintf("sign %d", part.Number), func() *http.Response {
			s.signed++
			return answerJSON(map[string]any{"parts": []partTarget{{
				Number:  part.Number,
				URL:     fmt.Sprintf("https://storage.test/object?part=%d&size=%d&url=%d", part.Number, part.Size, s.signed),
				Headers: map[string]string{"X-Checksum": part.SHA256},
			}}})
		}
	case route == "POST multipart/complete/":
		call, respond = "complete", func() *http.Response { return answerStatus(http.StatusOK) }
	case route == "DELETE multipart/":
		call, respond = "abort", func() *http.Response { return answerStatus(http.StatusNoContent) }
	case route == "POST agent-link/":
		call, respond = "link", func() *http.Response {
			s.urls++
			return answerJSON(map[string]string{"url": fmt.Sprintf("https://storage.test/object?link=%d", s.urls)})
		}
	case storage && req.Method == http.MethodPut && req.URL.Path == "/single":
		call, respond = "single", func() *http.Response { s.single = body; return answerStatus(http.StatusOK) }
	case storage && req.Method == http.MethodPut:
		number, err := strconv.ParseInt(req.URL.Query().Get("part"), 10, 64)
		require.NoError(s.t, err)
		assert.Equal(s.t, req.URL.Query().Get("size"), strconv.Itoa(len(body)))
		assert.Equal(s.t, int64(len(body)), req.ContentLength)
		assert.Equal(s.t, fmt.Sprintf("%x", sha256.Sum256(body)), req.Header.Get("X-Checksum"))
		call, respond = fmt.Sprintf("put %d", number), func() *http.Response {
			s.parts[number] = body
			return answerStatus(http.StatusOK)
		}
	case storage && req.Method == http.MethodGet:
		offset := 0
		if value := req.Header.Get("Range"); value != "" {
			_, err := fmt.Sscanf(value, "bytes=%d-", &offset)
			require.NoError(s.t, err)
		}
		assert.Equal(s.t, "identity", req.Header.Get("Accept-Encoding"))
		call, respond = fmt.Sprintf("get %d", offset), func() *http.Response { return s.serve(offset) }
	default:
		s.t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		return answerStatus(http.StatusNotFound), nil
	}
	s.calls = append(s.calls, call)
	if s.answer != nil {
		count := s.count(call)
		// An answer may block until its request ends, and a goroutine waiting
		// for the lock would keep the bubble's clock from reaching that point.
		resp, err := func() (*http.Response, error) {
			s.mu.Unlock()
			defer s.mu.Lock()
			return s.answer(req, call, count)
		}()
		if resp != nil || err != nil {
			return resp, err
		}
	}
	return respond(), nil
}

// serve answers a GET the way S3 does.
func (s *partsServer) serve(offset int) *http.Response {
	resp := answerStatus(http.StatusOK)
	if offset > 0 {
		resp.StatusCode = http.StatusPartialContent
		resp.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, len(s.object)-1, len(s.object)))
	}
	resp.Header.Set("ETag", `"object-1"`)
	resp.ContentLength = int64(len(s.object) - offset)
	resp.Body = io.NopCloser(bytes.NewReader(s.object[offset:]))
	return resp
}

// run executes one command against s inside a bubble.
func (s *partsServer) run(ctx context.Context, cmd common.CommandType, args *common.CommandArgs) partsRun {
	s.t.Helper()
	return s.runOver(ctx, s, cmd, args)
}

func (s *partsServer) runOver(ctx context.Context, transport http.RoundTripper, cmd common.CommandType, args *common.CommandArgs) (got partsRun) {
	s.t.Helper()
	args.URL, args.CommandID = "/api/webftp/transfer/", "command-1"
	s.withHandler(transport, func(h *FileHandler) {
		start := time.Now()
		got.code, got.message, got.err = h.Execute(ctx, cmd.String(), args)
		got.elapsed = time.Since(start)
	})
	return got
}

// withHandler gives use a handler that speaks to transport, and returns once
// everything it reported has arrived.
func (s *partsServer) withHandler(transport http.RoundTripper, use func(*FileHandler)) {
	s.t.Helper()
	s.parts = map[int64][]byte{}
	previous, queue := config.GlobalSettings, scheduler.Rqueue
	defer func() { config.GlobalSettings, scheduler.Rqueue = previous, queue }()
	config.GlobalSettings = config.Settings{HTTPThreads: 1, ServerURL: "https://alpacon.test", MaxDownloadBytes: previous.MaxDownloadBytes}
	stubFileHTTPTransport(s.t, transport)
	session := &scheduler.Session{BaseURL: "https://alpacon.test", Authorization: "agent-key", Client: &http.Client{Transport: transport}}
	reporters := scheduler.StartReporters(session, agent.NewContextManager())
	h := NewFileHandler(nil, session)
	h.demote = func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error) { return nil, nil }
	use(h)
	synctest.Wait()
	require.NoError(s.t, reporters.Shutdown(time.Second))
	s.mu.Lock() // the reporters may have been the last to write
	defer s.mu.Unlock()
}

type partsRun struct {
	code    int
	message string
	err     error
	elapsed time.Duration
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

// slowObject is an object of any size that arrives at a fixed speed.
type slowObject struct {
	rest  int64
	speed int64
}

func (o *slowObject) Read(p []byte) (int, error) {
	if o.rest == 0 {
		return 0, io.EOF
	}
	n := min(int64(len(p)), o.rest, o.speed)
	time.Sleep(time.Duration(float64(n) / float64(o.speed) * float64(time.Second)))
	clear(p[:n])
	o.rest -= n
	return int(n), nil
}

func answerStatus(status int) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody}
}

func answerJSON(v any) *http.Response {
	body, _ := json.Marshal(v)
	resp := answerStatus(http.StatusOK)
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp
}

// dropped cuts a response's body after n bytes.
func dropped(resp *http.Response, n int64) *http.Response {
	resp.Body = io.NopCloser(io.MultiReader(io.LimitReader(resp.Body, n), readFunc(func([]byte) (int, error) {
		return 0, errors.New("connection reset by peer")
	})))
	return resp
}

// stalled blocks a request until its context ends, as a dead connection does.
func stalled(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()
	return nil, context.Cause(req.Context())
}

func testContent(size int) []byte {
	content := make([]byte, size)
	for i := range content {
		content[i] = byte(i * 7 / 3)
	}
	return content
}

func uploadArgs(t *testing.T, content []byte) (*common.CommandArgs, string) {
	t.Helper()
	path := filepath.Join(testutil.CanonicalTempDir(t), "source")
	require.NoError(t, os.WriteFile(path, content, 0600))
	return &common.CommandArgs{
		Paths: []string{utils.ToWirePath(path)}, UseBlob: true, Content: "https://storage.test/single",
		Multipart: common.Multipart{InParts: true, MultipartThreshold: 2500},
	}, path
}

func TestUploadInParts(t *testing.T) {
	for _, size := range []int{2500, 3000, 3001} {
		content := testContent(size)
		args, _ := uploadArgs(t, content)
		synctest.Test(t, func(t *testing.T) {
			s := &partsServer{t: t}
			got := s.run(t.Context(), common.Upload, args)
			require.NoError(t, got.err)
			assert.Zero(t, got.code, got.message)

			count := (size + testPartSize - 1) / testPartSize
			want := []string{"start"}
			var stored []byte
			for n := 1; n <= count; n++ {
				want = append(want, fmt.Sprintf("sign %d", n), fmt.Sprintf("put %d", n))
				stored = append(stored, s.parts[int64(n)]...)
			}
			assert.Equal(t, append(want, "complete"), s.calls)
			assert.Equal(t, content, stored)
			assert.Equal(t, []map[string]any{{
				"success": true, "message": got.message, "type": "download",
				"command_id": "command-1", "size": float64(size),
				"expected_sha256": fmt.Sprintf("%x", sha256.Sum256(content)),
				"parts_sha256":    referencePartsSHA256(content, testPartSize),
			}}, s.stats)
		})
	}
}

// Without the server's word, and below its threshold, nothing about the
// request or the report may differ from a single upload.
func TestUploadStaysASinglePut(t *testing.T) {
	for _, tc := range []struct {
		name  string
		size  int
		parts common.Multipart
	}{
		{"not offered", 5000, common.Multipart{}},
		{"one byte below the threshold", 2499, common.Multipart{InParts: true, MultipartThreshold: 2500}},
		{"below the default threshold", 5000, common.Multipart{InParts: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := testContent(tc.size)
			args, _ := uploadArgs(t, content)
			args.Multipart = tc.parts
			args.Content = "/upload"
			args.UseBlob = false
			synctest.Test(t, func(t *testing.T) {
				var uploaded []byte
				s := &partsServer{t: t}
				transport := transferRoundTripper(func(req *http.Request) (*http.Response, error) {
					if req.URL.Path != "/upload" {
						return s.RoundTrip(req)
					}
					defer func() { _ = req.Body.Close() }()
					var err error
					uploaded, err = io.ReadAll(req.Body)
					return answerStatus(http.StatusOK), err
				})
				got := s.runOver(t.Context(), transport, common.Upload, args)
				require.NoError(t, got.err)
				assert.Zero(t, got.code, got.message)
				assert.Contains(t, string(uploaded), string(content))
				assert.Empty(t, s.calls)
				assert.Equal(t, []map[string]any{{"success": true, "message": got.message, "type": "download"}}, s.stats)
			})
		})
	}
}

func TestUploadRetriesOnlyTheFailedPart(t *testing.T) {
	expired := func(status int) func(*http.Request, string, int) (*http.Response, error) {
		return func(_ *http.Request, call string, count int) (*http.Response, error) {
			if call == "put 2" && count == 1 {
				return answerStatus(status), nil
			}
			return nil, nil
		}
	}
	want := []string{"start", "sign 1", "put 1", "sign 2", "put 2", "sign 2", "put 2", "sign 3", "put 3", "complete"}
	for _, tc := range []struct {
		name    string
		answer  func(*http.Request, string, int) (*http.Response, error)
		calls   []string
		elapsed time.Duration
	}{
		{"expired URL on MinIO", expired(http.StatusForbidden), want, time.Second},
		{"expired URL on Garage", expired(http.StatusBadRequest), want, time.Second},
		{"storage error", expired(http.StatusServiceUnavailable), want, time.Second},
		{"lost response", func(_ *http.Request, call string, count int) (*http.Response, error) {
			if call == "put 2" && count == 1 {
				return nil, errors.New("connection reset by peer")
			}
			return nil, nil
		}, want, time.Second},
		{"dead connection", func(req *http.Request, call string, count int) (*http.Response, error) {
			if call == "put 2" && count == 1 {
				return stalled(req)
			}
			return nil, nil
		}, want, 31 * time.Second},
		{"server asks to wait", func(_ *http.Request, call string, count int) (*http.Response, error) {
			if call == "sign 2" && count == 1 {
				resp := answerStatus(http.StatusTooManyRequests)
				resp.Header.Set("Retry-After", "7")
				return resp, nil
			}
			return nil, nil
		}, []string{"start", "sign 1", "put 1", "sign 2", "sign 2", "put 2", "sign 3", "put 3", "complete"}, 7 * time.Second},
		{"complete takes a while", func(_ *http.Request, call string, count int) (*http.Response, error) {
			if call == "complete" && count < 3 {
				return answerStatus(http.StatusAccepted), nil
			}
			return nil, nil
		}, []string{"start", "sign 1", "put 1", "sign 2", "put 2", "sign 3", "put 3", "complete", "complete", "complete"}, 6 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := testContent(2500)
			args, _ := uploadArgs(t, content)
			synctest.Test(t, func(t *testing.T) {
				s := &partsServer{t: t, answer: tc.answer}
				got := s.run(t.Context(), common.Upload, args)
				require.NoError(t, got.err)
				assert.Zero(t, got.code, got.message)
				assert.Equal(t, tc.calls, s.calls)
				assert.Equal(t, tc.elapsed, got.elapsed)
				assert.Equal(t, content, bytes.Join([][]byte{s.parts[1], s.parts[2], s.parts[3]}, nil))
			})
		})
	}
}

func TestFailedUploadIsAborted(t *testing.T) {
	refuse := func(name string, status int) func(*http.Request, string, int) (*http.Response, error) {
		return func(_ *http.Request, call string, _ int) (*http.Response, error) {
			if call == name {
				resp := answerStatus(status)
				resp.Header.Set("Location", "https://elsewhere.test/")
				return resp, nil
			}
			return nil, nil
		}
	}
	for _, tc := range []struct {
		name    string
		answer  func(*http.Request, string, int) (*http.Response, error)
		message string
		calls   map[string]int
	}{
		{"start refused", refuse("start", 409), "status 409", map[string]int{"start": 1, "sign 1": 0, "single": 0}},
		{"unusable plan", func(_ *http.Request, call string, _ int) (*http.Response, error) {
			if call == "start" {
				return answerJSON(partsPlan{testPartSize, 2}), nil
			}
			return nil, nil
		}, "unusable plan", map[string]int{"sign 1": 0}},
		{"session ended", refuse("sign 2", 403), "status 403", map[string]int{"sign 2": 1, "put 2": 0}},
		{"storage refuses for good", refuse("put 2", 404), "status 404", map[string]int{"put 2": 1}},
		{"retries run out", refuse("put 2", 403), "gave up after 6 attempts", map[string]int{"sign 2": 6, "put 2": 6, "put 3": 0}},
		{"redirect", refuse("put 1", 307), "status 307", map[string]int{"put 1": 1}},
		{"permanent redirect", refuse("put 1", 308), "status 308", map[string]int{"put 1": 1}},
		{"URL for another part", func(_ *http.Request, call string, _ int) (*http.Response, error) {
			if call == "sign 2" {
				return answerJSON(map[string]any{"parts": []partTarget{{Number: 1, URL: "https://storage.test/object"}}}), nil
			}
			return nil, nil
		}, "another part", map[string]int{"sign 2": 1, "put 2": 0}},
		{"complete refused", refuse("complete", 409), "status 409", map[string]int{"complete": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args, _ := uploadArgs(t, testContent(2500))
			synctest.Test(t, func(t *testing.T) {
				s := &partsServer{t: t, answer: tc.answer}
				got := s.run(t.Context(), common.Upload, args)
				require.NoError(t, got.err)
				assert.Equal(t, 1, got.code)
				assert.Contains(t, got.message, tc.message)
				assert.NotContains(t, got.message, "storage.test/", "a signed URL leaked")
				for call, count := range tc.calls {
					assert.Equal(t, count, s.count(call), call)
				}
				assert.Equal(t, "abort", s.calls[len(s.calls)-1])
				assert.Equal(t, []map[string]any{{"success": false, "message": got.message, "type": "download"}}, s.stats)
			})
		})
	}
}

func TestUploadFailsWhenTheSourceChanges(t *testing.T) {
	for name, change := range map[string]func(path string) error{
		"grows":    func(path string) error { return os.WriteFile(path, testContent(2501), 0600) },
		"shrinks":  func(path string) error { return os.Truncate(path, 2100) },
		"is empty": func(path string) error { return os.Truncate(path, 0) },
	} {
		t.Run(name, func(t *testing.T) {
			args, path := uploadArgs(t, testContent(2500))
			synctest.Test(t, func(t *testing.T) {
				s := &partsServer{t: t, answer: func(_ *http.Request, call string, _ int) (*http.Response, error) {
					if call == "put 2" {
						require.NoError(t, change(path))
					}
					return nil, nil
				}}
				got := s.run(t.Context(), common.Upload, args)
				assert.Equal(t, 1, got.code)
				assert.Contains(t, got.message, errSourceChanged.Error())
				assert.Zero(t, s.count("complete"))
				assert.Equal(t, 1, s.count("abort"))
			})
		})
	}
}

func TestIdleLimitCoversTheLastPart(t *testing.T) {
	args, _ := uploadArgs(t, testContent(2500))
	synctest.Test(t, func(t *testing.T) {
		s := &partsServer{t: t, answer: func(req *http.Request, call string, _ int) (*http.Response, error) {
			// Nothing leaves the agent after the second part.
			if call == "sign 3" {
				return stalled(req)
			}
			return nil, nil
		}}
		got := s.run(t.Context(), common.Upload, args)
		assert.ErrorIs(t, got.err, context.DeadlineExceeded)
		assert.Equal(t, common.TimeoutExitCode, got.code)
		assert.Equal(t, "Command timed out after 1m0s", got.message)
		assert.Equal(t, time.Minute, got.elapsed)
		assert.Equal(t, 1, s.count("abort"), "an ended context must not keep the upload from being aborted")
	})
}

func TestWaitTheServerAskedForIsNotIdle(t *testing.T) {
	args, _ := uploadArgs(t, testContent(2500))
	synctest.Test(t, func(t *testing.T) {
		s := &partsServer{t: t, answer: func(_ *http.Request, call string, count int) (*http.Response, error) {
			if call == "sign 2" && count <= 5 {
				resp := answerStatus(http.StatusTooManyRequests)
				resp.Header.Set("Retry-After", "60")
				return resp, nil
			}
			return nil, nil
		}}
		got := s.run(t.Context(), common.Upload, args)
		require.NoError(t, got.err)
		assert.Zero(t, got.code, got.message)
		assert.Equal(t, 150*time.Second, got.elapsed)
	})
}

// The report has already said that the file arrived, so a limit that runs out
// before the command returns must not turn it into a failure.
func TestLimitDoesNotUndoAFinishedTransfer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cause    error
		parts    bool
		code     int
		wantCode int
	}{
		{"idle after success", errFileIdle, true, 0, 0},
		{"limit after success", transferLimitError{time.Hour}, true, 0, 0},
		{"idle after failure", errFileIdle, true, 1, 124},
		{"limit after failure", transferLimitError{time.Hour}, true, 1, 124},
		{"idle without parts", errFileIdle, false, 0, 124},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			if tc.parts {
				var stop context.CancelFunc
				ctx, stop = withTransferLimit(ctx, time.Hour)
				defer stop()
			}
			ctx, cancel := context.WithCancelCause(ctx)
			cancel(tc.cause)
			code, _, err := commandOutcome(ctx, tc.code, "", nil)
			assert.Equal(t, tc.wantCode, code)
			assert.Equal(t, tc.wantCode != 0, err != nil)
		})
	}
}

func TestCompletionMayTakeLongerThanTheIdleLimit(t *testing.T) {
	args, _ := uploadArgs(t, testContent(2500))
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		s := &partsServer{t: t, answer: func(_ *http.Request, call string, _ int) (*http.Response, error) {
			if call == "complete" && time.Since(start) < 10*time.Minute {
				return answerStatus(http.StatusAccepted), nil
			}
			return nil, nil
		}}
		got := s.run(t.Context(), common.Upload, args)
		require.NoError(t, got.err)
		assert.Zero(t, got.code, got.message)
		assert.Greater(t, got.elapsed, 10*time.Minute)
	})
}

func TestUploadInPartsHitsItsLimit(t *testing.T) {
	args, _ := uploadArgs(t, testContent(2500))
	synctest.Test(t, func(t *testing.T) {
		s := &partsServer{t: t, answer: func(_ *http.Request, call string, _ int) (*http.Response, error) {
			if call == "complete" {
				return answerStatus(http.StatusAccepted), nil
			}
			return nil, nil
		}}
		got := s.run(t.Context(), common.Upload, args)
		assert.ErrorIs(t, got.err, context.DeadlineExceeded)
		assert.Equal(t, common.TimeoutExitCode, got.code)
		assert.Equal(t, "Command timed out after 1h0m0s", got.message)
		assert.Equal(t, time.Hour, got.elapsed)
		assert.Equal(t, 1, s.count("abort"))
		assert.Equal(t, []map[string]any{{"success": false, "message": got.message, "type": "download"}}, s.stats)
	})
}

func TestCanceledUploadIsAborted(t *testing.T) {
	args, _ := uploadArgs(t, testContent(2500))
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		s := &partsServer{t: t, answer: func(req *http.Request, call string, _ int) (*http.Response, error) {
			if call == "put 2" {
				cancel()
				return stalled(req)
			}
			return nil, nil
		}}
		got := s.run(ctx, common.Upload, args)
		assert.Equal(t, 1, got.code)
		assert.Zero(t, got.elapsed)
		assert.Equal(t, 1, s.count("put 2"))
		assert.Equal(t, 1, s.count("abort"))
	})
}

func downloadArgs(t *testing.T, content []byte) (*common.CommandArgs, string) {
	t.Helper()
	path := filepath.Join(testutil.CanonicalTempDir(t), "destination")
	return &common.CommandArgs{
		Type: "url", Content: "https://storage.test/object?link=0", Path: utils.ToWirePath(path), AllowOverwrite: true,
		Multipart: common.Multipart{InParts: true, DeclaredSize: int64(len(content)), PartSize: testPartSize, PartsSHA256: referencePartsSHA256(content, testPartSize)},
	}, path
}

func TestDownloadContinuesWhereItStopped(t *testing.T) {
	const size = 2500
	cut := func(call string, at int64) func(*partsServer, *http.Request, string, int) (*http.Response, error) {
		return func(s *partsServer, _ *http.Request, got string, count int) (*http.Response, error) {
			if got == call && count == 1 {
				return dropped(s.serve(0), at), nil
			}
			return nil, nil
		}
	}
	for _, tc := range []struct {
		name    string
		answer  func(*partsServer, *http.Request, string, int) (*http.Response, error)
		calls   []string
		elapsed time.Duration
	}{
		{"no interruption", nil, []string{"get 0"}, 0},
		{"dropped in the first part", cut("get 0", 1), []string{"get 0", "get 1"}, time.Second},
		{"dropped between parts", cut("get 0", 1000), []string{"get 0", "get 1000"}, time.Second},
		{"dropped before the last byte", cut("get 0", 2499), []string{"get 0", "get 2499"}, time.Second},
		{"dropped before any byte", cut("get 0", 0), []string{"get 0", "get 0"}, time.Second},
		{"dropped after the last byte", cut("get 0", 2500), []string{"get 0"}, 0},
		{"closed early without an error", func(s *partsServer, _ *http.Request, call string, _ int) (*http.Response, error) {
			if call == "get 0" {
				resp := s.serve(0)
				resp.Body = io.NopCloser(io.LimitReader(resp.Body, 700))
				return resp, nil
			}
			return nil, nil
		}, []string{"get 0", "get 700"}, time.Second},
		{"URL expired", func(s *partsServer, req *http.Request, call string, _ int) (*http.Response, error) {
			if call == "get 0" {
				return dropped(s.serve(0), 1500), nil
			}
			if call == "get 1500" && req.URL.Query().Get("link") == "0" {
				return answerStatus(http.StatusForbidden), nil
			}
			return nil, nil
		}, []string{"get 0", "get 1500", "link", "get 1500"}, 3 * time.Second},
		{"URL expired before the start", func(_ *partsServer, req *http.Request, call string, _ int) (*http.Response, error) {
			if call == "get 0" && req.URL.Query().Get("link") == "0" {
				return answerStatus(http.StatusBadRequest), nil
			}
			return nil, nil
		}, []string{"get 0", "link", "get 0"}, time.Second},
		{"dead connection", func(_ *partsServer, req *http.Request, call string, count int) (*http.Response, error) {
			if call == "get 0" && count == 1 {
				return stalled(req)
			}
			return nil, nil
		}, []string{"get 0", "get 0"}, 31 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := testContent(size)
			args, path := downloadArgs(t, content)
			synctest.Test(t, func(t *testing.T) {
				s := &partsServer{t: t, object: content}
				s.answer = func(req *http.Request, call string, count int) (*http.Response, error) {
					if strings.HasPrefix(call, "get ") && call != "get 0" {
						assert.Equal(t, `"object-1"`, req.Header.Get("If-Match"))
					}
					if tc.answer == nil {
						return nil, nil
					}
					return tc.answer(s, req, call, count)
				}
				got := s.run(t.Context(), common.Download, args)
				require.NoError(t, got.err)
				assert.Zero(t, got.code, got.message)
				assert.Equal(t, tc.calls, s.calls)
				assert.Equal(t, tc.elapsed, got.elapsed)
				received, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, content, received)
				require.Len(t, s.stats, 1)
				assert.Equal(t, map[string]any{
					"success": true, "message": s.stats[0]["message"], "type": "upload",
					"command_id": "command-1", "size": float64(size),
					"observed_sha256": fmt.Sprintf("%x", sha256.Sum256(content)),
					"parts_sha256":    args.PartsSHA256,
				}, s.stats[0])
			})
		})
	}
}

// A download that brings something each time may be interrupted any number of
// times; only failures in a row count.
func TestDownloadCountsOnlyFailuresInARow(t *testing.T) {
	content := testContent(2500)
	args, path := downloadArgs(t, content)
	synctest.Test(t, func(t *testing.T) {
		s := &partsServer{t: t, object: content}
		s.answer = func(_ *http.Request, call string, _ int) (*http.Response, error) {
			var offset int
			if _, err := fmt.Sscanf(call, "get %d", &offset); err == nil && offset < 2400 {
				return dropped(s.serve(offset), 100), nil
			}
			return nil, nil
		}
		got := s.run(t.Context(), common.Download, args)
		assert.Zero(t, got.code, got.message)
		assert.Len(t, s.calls, 25)
		received, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, content, received)
	})
}

func TestFailedDownloadKeepsTheExistingFile(t *testing.T) {
	resumed := func(change func(*http.Response)) func(*partsServer, string) *http.Response {
		return func(s *partsServer, call string) *http.Response {
			switch call {
			case "get 0":
				return dropped(s.serve(0), 1500)
			case "get 1500":
				resp := s.serve(1500)
				change(resp)
				return resp
			}
			return nil
		}
	}
	first := func(change func(*http.Response)) func(*partsServer, string) *http.Response {
		return func(s *partsServer, call string) *http.Response {
			if call != "get 0" {
				return nil
			}
			resp := s.serve(0)
			change(resp)
			return resp
		}
	}
	for _, tc := range []struct {
		name    string
		answer  func(*partsServer, string) *http.Response
		message string
		gets    int
	}{
		{"wrong content", first(func(r *http.Response) { r.Body = io.NopCloser(bytes.NewReader(make([]byte, 2500))) }), "does not match its digest", 1},
		{"wrong size", first(func(r *http.Response) { r.ContentLength = 2499 }), "2499 bytes offered, 2500 expected", 1},
		{"no ETag", first(func(r *http.Response) { r.Header.Del("ETag") }), "no strong ETag", 1},
		{"weak ETag", first(func(r *http.Response) { r.Header.Set("ETag", `W/"object-1"`) }), "no strong ETag", 1},
		{"range ignored", resumed(func(r *http.Response) { *r = *answerStatus(http.StatusOK) }), "cannot continue from byte 1500", 2},
		{"range starts elsewhere", resumed(func(r *http.Response) { r.Header.Set("Content-Range", "bytes 1400-2499/2500") }), "offered", 2},
		{"object of another size", resumed(func(r *http.Response) { r.Header.Set("Content-Range", "bytes 1500-2499/2600") }), "offered", 2},
		{"object replaced", resumed(func(r *http.Response) { *r = *answerStatus(http.StatusPreconditionFailed) }), "the file changed", 2},
		{"ETag differs", resumed(func(r *http.Response) { r.Header.Set("ETag", `"object-2"`) }), "the file changed", 2},
		{"range not satisfiable", resumed(func(r *http.Response) { *r = *answerStatus(http.StatusRequestedRangeNotSatisfiable) }), "status 416", 2},
		{"object gone", first(func(r *http.Response) { *r = *answerStatus(http.StatusNotFound) }), "status 404", 1},
		{"storage down", first(func(r *http.Response) { *r = *answerStatus(http.StatusServiceUnavailable) }), "gave up after 6 attempts", 6},
		{"renewal refused", func(_ *partsServer, call string) *http.Response {
			return answerStatus(http.StatusForbidden)
		}, "renew the download URL: the server answered with status 403", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := testContent(2500)
			args, path := downloadArgs(t, content)
			args.AllowUnzip = true
			require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
			// Unpacking either file would fail with another message.
			synctest.Test(t, func(t *testing.T) {
				s := &partsServer{t: t, object: content}
				s.answer = func(_ *http.Request, call string, _ int) (*http.Response, error) { return tc.answer(s, call), nil }
				got := s.run(t.Context(), common.Download, args)
				require.NoError(t, got.err)
				assert.Equal(t, 1, got.code)
				assert.Contains(t, got.message, tc.message)
				gets := 0
				for _, call := range s.calls {
					if strings.HasPrefix(call, "get ") {
						gets++
					}
				}
				assert.Equal(t, tc.gets, gets)
				kept, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, "original", string(kept))
				assert.Equal(t, []map[string]any{{"success": false, "message": got.message, "type": "upload"}}, s.stats)
			})
		})
	}
}

func TestDownloadRefusesAnUnusableDescription(t *testing.T) {
	for name, change := range map[string]func(*common.CommandArgs){
		"no size":         func(a *common.CommandArgs) { a.DeclaredSize = 0 },
		"no part size":    func(a *common.CommandArgs) { a.PartSize = 0 },
		"no digest":       func(a *common.CommandArgs) { a.PartsSHA256 = "" },
		"wrong count":     func(a *common.CommandArgs) { a.PartsSHA256 = strings.Replace(a.PartsSHA256, "-3", "-4", 1) },
		"longer count":    func(a *common.CommandArgs) { a.PartsSHA256 = strings.Replace(a.PartsSHA256, "-3", "-13", 1) },
		"inline content":  func(a *common.CommandArgs) { a.Type = "text" },
		"above the limit": func(*common.CommandArgs) { config.GlobalSettings.MaxDownloadBytes = 2499 },
	} {
		t.Run(name, func(t *testing.T) {
			previous := config.GlobalSettings
			t.Cleanup(func() { config.GlobalSettings = previous })
			args, path := downloadArgs(t, testContent(2500))
			change(args)
			synctest.Test(t, func(t *testing.T) {
				s := &partsServer{t: t}
				got := s.run(t.Context(), common.Download, args)
				assert.Equal(t, 1, got.code)
				assert.Empty(t, s.calls)
				_, err := os.Stat(path)
				require.ErrorIs(t, err, os.ErrNotExist)
			})
		})
	}
}

func TestDownloadOfSeveralFilesInParts(t *testing.T) {
	content := testContent(2500)
	good, goodPath := downloadArgs(t, content)
	bad, badPath := downloadArgs(t, content)
	bad.PartsSHA256 = referencePartsSHA256([]byte("something else"), 5)
	file := func(a *common.CommandArgs) common.File {
		return common.File{Type: a.Type, Content: a.Content, Path: a.Path, URL: "/api/webftp/transfer/", Multipart: a.Multipart}
	}
	synctest.Test(t, func(t *testing.T) {
		s := &partsServer{t: t, object: content}
		s.run(t.Context(), common.Download, &common.CommandArgs{Files: []common.File{file(good), file(bad)}})
		received, err := os.ReadFile(goodPath)
		require.NoError(t, err)
		assert.Equal(t, content, received)
		_, err = os.Stat(badPath)
		require.ErrorIs(t, err, os.ErrNotExist)
		require.Len(t, s.stats, 2)
		succeeded := 0
		for _, stat := range s.stats {
			if stat["success"] == true {
				succeeded++
				assert.Equal(t, "command-1", stat["command_id"])
				assert.Equal(t, good.PartsSHA256, stat["parts_sha256"])
			}
		}
		assert.Equal(t, 1, succeeded)
	})
}

func TestDownloadRunsPastAnHourWhenItsSizeAllows(t *testing.T) {
	// A hundred files share one limit, so none of them needs much free space.
	const each = 200_000_000
	args, _ := downloadArgs(t, testContent(2500))
	file := common.File{Type: "url", Content: args.Content, Path: args.Path, URL: "/api/webftp/transfer/", Multipart: common.Multipart{
		InParts: true, DeclaredSize: each, PartSize: 16 << 20, PartsSHA256: strings.Repeat("A", 43) + "=-12",
	}}
	synctest.Test(t, func(t *testing.T) {
		s := &partsServer{t: t, answer: func(*http.Request, string, int) (*http.Response, error) {
			resp := answerStatus(http.StatusOK)
			resp.Header.Set("ETag", `"object-1"`)
			resp.ContentLength = each
			resp.Body = io.NopCloser(&slowObject{rest: each, speed: 1000})
			return resp, nil
		}}
		got := s.run(t.Context(), common.Download, &common.CommandArgs{Files: slices.Repeat([]common.File{file}, 100)})
		assert.ErrorIs(t, got.err, context.DeadlineExceeded)
		assert.Equal(t, "Command timed out after 1h3m35s", got.message)
	})
}

func TestTransferLimits(t *testing.T) {
	stored := func(size int64) common.Multipart { return common.Multipart{InParts: true, DeclaredSize: size} }
	const fifty = 50_000_000_000
	for _, tc := range []struct {
		name string
		cmd  common.CommandType
		args common.CommandArgs
		want time.Duration
	}{
		{"small", common.Download, common.CommandArgs{Multipart: stored(1)}, time.Hour},
		{"exactly an hour", common.Download, common.CommandArgs{Multipart: stored(3600 * slowestTransfer)}, time.Hour},
		{"50 GB", common.Download, common.CommandArgs{Multipart: stored(fifty)}, 9537 * time.Second},
		{"50 GB folder", common.Download, common.CommandArgs{Multipart: stored(fifty), AllowUnzip: true}, 13137 * time.Second},
		{"several files", common.Download, common.CommandArgs{Files: []common.File{{Multipart: stored(fifty / 2)}, {AllowUnzip: true}, {Multipart: stored(fifty / 2)}}}, 9537 * time.Second},
		{"nonsensical sizes", common.Download, common.CommandArgs{Files: []common.File{{Multipart: stored(1<<63 - 1)}, {Multipart: stored(1<<63 - 1)}, {Multipart: stored(-1)}}}, 214_748_365 * time.Second},
		{"upload before its size is known", common.Upload, common.CommandArgs{Multipart: stored(fifty)}, time.Hour},
	} {
		got := commandLimit(tc.cmd.String(), &tc.args)
		assert.Equal(t, tc.want, got, tc.name)
	}
	assert.Equal(t, 9537*time.Second, sizeLimit(fifty))
}

func TestRestartedLimitCountsFromTheRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := withTransferLimit(t.Context(), time.Hour)
		defer cancel()
		start := time.Now()
		time.Sleep(50 * time.Minute)
		restartTransferLimit(ctx, 2*time.Hour)
		<-ctx.Done()
		assert.Equal(t, 170*time.Minute, time.Since(start))
		assert.Equal(t, transferLimitError{170 * time.Minute}, context.Cause(ctx))
		assert.ErrorContains(t, context.Cause(ctx), "Command timed out after 2h50m0s")
	})
}

func TestResumeOffsetsBeyondFourGiB(t *testing.T) {
	const size, offset = 6 << 30, 5<<30 + 1
	var got http.Header
	d := &partsDownload{
		ctx: t.Context(), etag: `"object-1"`, digest: newPartsDigest(16 << 20),
		object: common.Multipart{DeclaredSize: size, PartSize: 16 << 20},
		open: func(_ context.Context, _ string, header http.Header) (*http.Response, error) {
			got = header
			resp := answerStatus(http.StatusPartialContent)
			resp.Header.Set("Content-Range", "bytes 5368709121-6442450943/6442450944")
			resp.Header.Set("ETag", `"object-1"`)
			resp.ContentLength = size - offset
			return resp, nil
		},
	}
	d.digest.size = offset
	require.NoError(t, d.connect())
	defer func() { _ = d.Close() }()
	assert.Equal(t, "bytes=5368709121-", got.Get("Range"))
}

func TestFolderUploadChecksTheTempSpaceFirst(t *testing.T) {
	dir := testutil.CanonicalTempDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "file"), testContent(5000), 0600))
	args, _ := uploadArgs(t, nil)
	args.Paths = []string{utils.ToWirePath(dir)}

	space, err := newArchiveSpace(filepath.Join(dir, "archive"), 2500)
	require.NoError(t, err)
	require.NoError(t, space.Check(t.Context(), []string{dir}, true, nil))
	space.Free = 4999
	require.ErrorContains(t, space.Check(t.Context(), []string{dir}, true, nil), "not enough free space")
	space.From = 5001
	require.NoError(t, space.Check(t.Context(), []string{dir}, true, nil), "a folder below the threshold is not checked")

	synctest.Test(t, func(t *testing.T) {
		s := &partsServer{t: t}
		args.MultipartThreshold = 100
		got := s.run(t.Context(), common.Upload, args)
		require.NoError(t, got.err)
		assert.Zero(t, got.code, got.message)
		assert.Contains(t, s.calls, "complete")
		assert.True(t, bytes.HasPrefix(s.parts[1], []byte("PK")))
	})
}

// The transport may still be reading a part when its response is already here,
// and the next part goes into the same memory.
func TestPutPartWaitsUntilTheTransportLetsGo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stubFileHTTPTransport(t, transferRoundTripper(func(req *http.Request) (*http.Response, error) {
			go func() {
				time.Sleep(3 * time.Second)
				_ = req.Body.Close()
			}()
			return answerStatus(http.StatusServiceUnavailable), nil
		}))
		start := time.Now()
		require.ErrorContains(t, putPart(t.Context(), partTarget{URL: "https://storage.test/object"}, testContent(10)), "status 503")
		assert.Equal(t, 3*time.Second, time.Since(start))
	})
}

// The report and the result of one command must agree on whether it succeeded.
func TestReportAgreesWithTheResult(t *testing.T) {
	for _, cause := range []error{errFileIdle, transferLimitError{time.Hour}} {
		for _, code := range []int{0, 1} {
			synctest.Test(t, func(t *testing.T) {
				s := &partsServer{t: t}
				s.withHandler(s, func(h *FileHandler) {
					ctx, stop := withTransferLimit(t.Context(), time.Hour)
					defer stop()
					ctx, cancel := context.WithCancelCause(ctx)
					cancel(cause)
					// A file below the threshold has no parts to report.
					h.statFileTransfer(ctx, code, download, "message", &common.CommandArgs{URL: "/api/webftp/transfer/"}, nil)
					got, _, _ := commandOutcome(ctx, code, "message", nil)
					assert.Equal(t, code == 0, got == 0)
				})
				require.Len(t, s.stats, 1)
				assert.Equal(t, code == 0, s.stats[0]["success"])
				assert.Equal(t, code == 0, s.stats[0]["message"] == "message")
			})
		}
	}
}

func TestTimeoutKeepsTheDamageWarning(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errFileIdle)
	code, message, err := commandOutcome(ctx, 1, transferio.DamageWarning+": signal: killed", nil)
	assert.Equal(t, common.TimeoutExitCode, code)
	assert.Equal(t, "Command timed out after 1m0s: the existing file may be damaged: signal: killed", message)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	_, message, _ = commandOutcome(ctx, 1, "write failed", nil)
	assert.Equal(t, "Command timed out after 1m0s", message)
}

type failingSource struct {
	io.Reader
	err error
}

func (s failingSource) Close() error { return s.err }

// A demoted read reports its failure only when it is closed, also when all the
// bytes had arrived.
func TestUploadReportsAFailedRead(t *testing.T) {
	broken := errors.New("cat: input/output error")
	for _, arrived := range []int{1500, 2500} {
		synctest.Test(t, func(t *testing.T) {
			s := &partsServer{t: t}
			s.withHandler(s, func(h *FileHandler) {
				src := failingSource{bytes.NewReader(testContent(arrived)), broken}
				size := func() (int64, error) { return 2500, nil }
				_, err := h.uploadInParts(t.Context(), &common.CommandArgs{URL: "/api/webftp/transfer/"}, src, 2500, size)
				require.ErrorIs(t, err, broken)
			})
			assert.Zero(t, s.count("complete"))
			assert.Equal(t, 1, s.count("abort"))
		})
	}
}

// Building an archive must not take from the time the upload gets.
func TestUploadInPartsGetsItsOwnLimit(t *testing.T) {
	args, _ := uploadArgs(t, testContent(2500))
	synctest.Test(t, func(t *testing.T) {
		s := &partsServer{t: t, answer: func(_ *http.Request, call string, _ int) (*http.Response, error) {
			if call == "start" {
				time.Sleep(15 * time.Second)
			}
			if call == "complete" {
				return answerStatus(http.StatusAccepted), nil
			}
			return nil, nil
		}}
		got := s.run(t.Context(), common.Upload, args)
		assert.Equal(t, "Command timed out after 1h0m15s", got.message)
	})
}

// While the disk is what a download waits for, its connection is not stalled.
func TestSlowDiskDoesNotDropTheConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		content := testContent(2500)
		s := &partsServer{t: t, object: content}
		opened := 0
		d := &partsDownload{
			ctx: t.Context(), digest: newPartsDigest(testPartSize),
			object: common.Multipart{DeclaredSize: 2500, PartSize: testPartSize, PartsSHA256: referencePartsSHA256(content, testPartSize)},
			open: func(ctx context.Context, _ string, _ http.Header) (*http.Response, error) {
				opened++
				resp := s.serve(0)
				body := resp.Body
				resp.Body = io.NopCloser(readFunc(func(p []byte) (int, error) {
					if ctx.Err() != nil {
						return 0, context.Cause(ctx)
					}
					return body.Read(p)
				}))
				return resp, nil
			},
		}
		defer func() { _ = d.Close() }()
		buffer := make([]byte, 1000)
		for range 3 {
			_, err := d.Read(buffer)
			require.NoError(t, err)
			time.Sleep(2 * requestStallTimeout)
		}
		_, err := d.Read(buffer)
		assert.Equal(t, io.EOF, err)
		assert.Equal(t, 1, opened)
	})
}

func TestPartsPlanCheck(t *testing.T) {
	const size = 5 << 40
	for _, tc := range []struct {
		name string
		size int64
		plan partsPlan
		ok   bool
	}{
		{"largest part", maxPartSize, partsPlan{maxPartSize, 1}, true},
		{"part too large", maxPartSize + 1, partsPlan{maxPartSize + 1, 1}, false},
		{"most parts", maxPartCount * 10, partsPlan{10, maxPartCount}, true},
		{"too many parts", maxPartCount*10 + 1, partsPlan{10, maxPartCount + 1}, false},
		{"no part size", size, partsPlan{0, 1}, false},
		{"one part too few", 2001, partsPlan{1000, 2}, false},
	} {
		assert.Equal(t, tc.ok, tc.plan.check(tc.size) == nil, tc.name)
	}
}

func TestStorageURLCheck(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://storage.test/object?signature=secret": true,
		"http://10.0.0.1:9000/object":                  true,
		"/object?signature=secret":                     false,
		"file:///etc/shadow?signature=secret":          false,
		"https://user@storage.test/?signature=secret":  false,
		"https://:443/?signature=secret":               false,
		"https://storage.test/%zz?signature=secret":    false,
	} {
		err := checkStorageURL(raw)
		if ok {
			assert.NoError(t, err, raw)
		} else {
			require.Error(t, err, raw)
			assert.NotContains(t, err.Error(), "secret")
		}
	}
}
