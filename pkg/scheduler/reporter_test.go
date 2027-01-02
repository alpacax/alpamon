package scheduler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestReporter builds a Reporter wired to an httptest server through
// InitSession, mirroring how the real agent constructs its session.
func newTestReporter(t *testing.T, handler http.HandlerFunc) (*Reporter, *int32) {
	t.Helper()
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		handler(w, r)
	}))
	t.Cleanup(server.Close)

	config.GlobalSettings = config.Settings{
		ServerURL: server.URL,
		SSLVerify: false,
		ID:        "test",
		Key:       "test",
	}

	session := InitSession()
	return NewReporter(0, session), &hits
}

func TestReporterShutdownDuringReportPreparation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	recorder := &deadlineRecorder{}
	reporter := NewReporter(0, &Session{BaseURL: "https://workspace.example.test", Client: &http.Client{Transport: recorder}})
	reporter.query(ctx, PriorityEntry{
		method: http.MethodPut, url: "/report",
		data: ReportBody(func(context.Context, string) any {
			cancel()
			return "body"
		}),
	})
	assert.False(t, recorder.called)
}

func TestReporter_GivenChunkPastExpiryPlusGrace_WhenProcessed_ThenDroppedWithoutDelivering(t *testing.T) {
	reporter, hits := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	entry := PriorityEntry{
		method: http.MethodPost,
		url:    "/chunk",
		data:   json.RawMessage(`{}`),
		due:    time.Now().Add(-time.Second),
		expiry: time.Now().Add(-time.Millisecond),
		retry:  RetryLimit,
	}

	reporter.processEntry(t.Context(), entry)

	assert.Equal(t, int32(0), atomic.LoadInt32(hits), "an expired chunk must never reach the server")
}

func TestReporter_GivenChunkQueuedBeforeDeadlineButDrainedWithinGrace_WhenProcessed_ThenDelivered(t *testing.T) {
	reporter, hits := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// The command's deadline has already passed, but this entry is still
	// inside the chunkDeliveryGrace window: it must still be delivered.
	entry := PriorityEntry{
		method: http.MethodPost,
		url:    "/chunk",
		data:   json.RawMessage(`{}`),
		due:    time.Now().Add(-time.Second),
		expiry: time.Now().Add(time.Minute),
		retry:  RetryLimit,
	}

	reporter.processEntry(t.Context(), entry)

	assert.Equal(t, int32(1), atomic.LoadInt32(hits), "a chunk still within its grace window must be delivered")
}

func TestReporter_GivenRetryAfterFailure_WhenBackoffCrossesExpiry_ThenResurrectedEntryIsDropped(t *testing.T) {
	reporter, hits := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	newRequestQueue()

	entry := PriorityEntry{
		method: http.MethodPost,
		url:    "/chunk",
		data:   json.RawMessage(`{}`),
		due:    time.Now().Add(-10 * time.Second),
		expiry: time.Now().Add(time.Minute),
		retry:  RetryLimit,
	}

	reporter.query(t.Context(), entry)
	require.Equal(t, int32(1), atomic.LoadInt32(hits), "first attempt should have reached the server")
	require.Equal(t, 1, queueSize(), "failed entry with retries left should be requeued")

	requeued := getOne(t)

	assert.Equal(t, entry.expiry, requeued.expiry, "requeue must carry the original expiry")

	requeued.expiry = time.Now().Add(-time.Millisecond) // stands in for the backoff wait outliving expiry
	reporter.processEntry(t.Context(), requeued)

	assert.Equal(t, int32(1), atomic.LoadInt32(hits), "retry/backoff must not resurrect a chunk past its expiry")
}

// Backoff was added to the entry's old due time, so on a backed-up queue it vanished.
func TestReporter_GivenFailureOnBackedUpQueue_WhenRequeued_ThenBackoffCountsFromNow(t *testing.T) {
	reporter, _ := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	newRequestQueue()

	reporter.query(t.Context(), PriorityEntry{
		method: http.MethodPost,
		url:    "/chunk",
		data:   json.RawMessage(`{}`),
		due:    time.Now().Add(-10 * time.Second),
		retry:  RetryLimit,
	})

	require.Equal(t, 1, queueSize(), "a 500 should be requeued")
	assert.True(t, getOne(t).due.After(time.Now()), "the retry should wait, not fire at once")
}

// 400, 401 and 404 fail the same way on every retry.
func TestReporter_GivenNonRetryableStatus_WhenQueried_ThenNotRequeued(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			reporter, hits := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			})
			newRequestQueue()

			reporter.query(t.Context(), PriorityEntry{
				method: http.MethodPost,
				url:    "/chunk",
				data:   json.RawMessage(`{}`),
				due:    time.Now(),
				retry:  RetryLimit,
			})

			assert.Equal(t, int32(1), atomic.LoadInt32(hits), "the request should be sent once")
			assert.Zero(t, queueSize(), "a status that fails again must not be requeued")
		})
	}
}

// A 429 carries the server's own wait, which the reporter ignored.
func TestReporter_Given429WithRetryAfter_WhenRequeued_ThenWaitsAtLeastRetryAfter(t *testing.T) {
	reporter, _ := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	newRequestQueue()

	reporter.query(t.Context(), PriorityEntry{
		method: http.MethodPost,
		url:    "/chunk",
		data:   json.RawMessage(`{}`),
		due:    time.Now(),
		retry:  RetryLimit,
	})

	require.Equal(t, 1, queueSize(), "a 429 should be requeued")
	assert.True(t, getOne(t).due.After(time.Now().Add(25*time.Second)), "the retry should wait for Retry-After")
}

// A 503 may carry Retry-After too (RFC 9110), and the reporter must wait for it.
func TestReporter_Given503WithRetryAfter_WhenRequeued_ThenWaitsAtLeastRetryAfter(t *testing.T) {
	reporter, _ := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	newRequestQueue()

	reporter.query(t.Context(), PriorityEntry{
		method: http.MethodPost,
		url:    "/chunk",
		data:   json.RawMessage(`{}`),
		due:    time.Now(),
		retry:  RetryLimit,
	})

	require.Equal(t, 1, queueSize(), "a 503 should be requeued")
	assert.True(t, getOne(t).due.After(time.Now().Add(25*time.Second)), "the retry should wait for Retry-After")
}

// 403 stays retryable: an edge rate limit may answer it, so it must not be dropped like a 401.
func TestReporter_GivenForbidden_WhenQueried_ThenRequeuedWithBackoff(t *testing.T) {
	reporter, _ := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	newRequestQueue()

	reporter.query(t.Context(), PriorityEntry{
		method: http.MethodPost,
		url:    "/chunk",
		data:   json.RawMessage(`{}`),
		due:    time.Now(),
		retry:  RetryLimit,
	})

	require.Equal(t, 1, queueSize(), "a 403 should be requeued")
	assert.True(t, getOne(t).due.After(time.Now()), "the retry should wait")
}

// A retry waiting out its backoff must not hold back an entry that is due, whatever the priorities.
func TestReporter_GivenFutureEntryAheadByPriority_WhenWaitingForEntry_ThenDueEntryComesFirst(t *testing.T) {
	reporter, _ := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	newRequestQueue()
	Rqueue.Post("/chunk", json.RawMessage(`{}`), 10, time.Now().Add(time.Minute))
	Rqueue.Post("/fin", json.RawMessage(`{}`), 11, time.Time{})

	entry, ok := reporter.waitForEntry(t.Context())

	require.True(t, ok)
	assert.Equal(t, "/fin", entry.url, "the due entry should be taken, not the one still backing off")
}

// A reporter sleeping on a backing-off entry must wake for a new due entry, not finish its sleep.
func TestReporter_GivenOnlyBackingOffEntry_WhenDueEntryEnqueued_ThenTakenWithoutDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		newRequestQueue()
		Rqueue.Post("/chunk", json.RawMessage(`{}`), 10, time.Now().Add(time.Minute))
		reporter := NewReporter(0, nil)
		got := make(chan PriorityEntry, 1)
		go func() {
			entry, _ := reporter.waitForEntry(t.Context())
			got <- entry
		}()
		synctest.Wait()

		start := time.Now()
		Rqueue.Post("/fin", json.RawMessage(`{}`), 11, time.Time{})
		entry := <-got

		assert.Equal(t, "/fin", entry.url)
		assert.Zero(t, time.Since(start), "the reporter should wake on enqueue")
	})
}

// With nothing due, the reporter sleeps until the backing-off entry falls due, then takes it.
func TestReporter_GivenOnlyBackingOffEntry_WhenItFallsDue_ThenTakenAtItsDueTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		newRequestQueue()
		Rqueue.Post("/chunk", json.RawMessage(`{}`), 10, time.Now().Add(time.Minute))
		reporter := NewReporter(0, nil)
		start := time.Now()

		entry, ok := reporter.waitForEntry(t.Context())

		require.True(t, ok)
		assert.Equal(t, "/chunk", entry.url)
		assert.Equal(t, time.Minute, time.Since(start), "the reporter should wake when the entry falls due")
	})
}

func useQueueOf(t *testing.T, capacity int) {
	t.Helper()
	newRequestQueue()
	Rqueue.queue = newPriorityQueue(capacity)
}

func TestReporter_GivenFullQueue_WhenResultMeets5xx_ThenItIsDeliveredOnceTheServerRecovers(t *testing.T) {
	var failing atomic.Bool
	failing.Store(true)
	reporter, hits := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		if failing.Load() {
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	useQueueOf(t, 1)
	Rqueue.PostResult("/fin", &protocol.CommandResponse{}, 1)
	result := getOne(t)
	const full = 1 + resultReserve
	for range full { // other results take every slot during the request
		Rqueue.PostResult("/other", &protocol.CommandResponse{}, 1)
	}

	reporter.query(t.Context(), result)

	require.Equal(t, full+1, queueSize(), "the result must return to a full queue")
	failing.Store(false)
	retried := getOne(t)
	for retried.url != "/fin" {
		retried = getOne(t)
	}
	reporter.query(t.Context(), retried)
	assert.EqualValues(t, 2, atomic.LoadInt32(hits), "one failure, then one delivery")
}

func TestReporter_GivenOutageLongerThanRetryLimit_WhenServerRecovers_ThenResultIsDeliveredOnce(t *testing.T) {
	const failures = RetryLimit * 3
	for _, status := range []int{http.StatusBadGateway, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var delivered, seen atomic.Int32
			reporter, _ := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
				if seen.Add(1) <= failures {
					w.WriteHeader(status)
					return
				}
				delivered.Add(1)
			})
			newRequestQueue()
			Rqueue.PostResult("/fin", &protocol.CommandResponse{}, 10)

			result, want := getOne(t), time.Second
			for range failures {
				before := time.Now()
				reporter.query(t.Context(), result)
				after := time.Now()
				require.Equal(t, 1, queueSize(), "a failing server must not drop the result")
				result = getOne(t)
				require.False(t, result.due.Before(before.Add(want)), "the backoff must double: %v", result.due.Sub(before))
				require.False(t, result.due.After(after.Add(want)), "the backoff must stop at 64 seconds: %v", result.due.Sub(after))
				want = min(2*want, 64*time.Second)
			}
			reporter.query(t.Context(), result)

			assert.EqualValues(t, 1, delivered.Load())
			assert.Zero(t, queueSize(), "a delivered result must not be sent again")
		})
	}
}

// Any 5xx may carry Retry-After, not only a 503. Live output would expire waiting for it.
func TestReporter_GivenRetryAfter_WhenRequeued_ThenAResultWaitsForItOnEvery5xxOnlyPastTheRetryLimit(t *testing.T) {
	const past = RetryLimit // the failure at which any other report is dropped
	tests := map[string]struct {
		status     int
		retryAfter string
		keep       bool
		attempt    int
		want       time.Duration
	}{
		"result, first retry on 502":        {http.StatusBadGateway, "300", true, 0, time.Second},
		"result, last retry on 502":         {http.StatusBadGateway, "300", true, past - 1, 16 * time.Second},
		"result, first retry on 429":        {http.StatusTooManyRequests, "300", true, 0, maxRetryAfter},
		"result, first retry on 503":        {http.StatusServiceUnavailable, "300", true, 0, maxRetryAfter},
		"result, past the limit on 500":     {http.StatusInternalServerError, "120", true, past, 2 * time.Minute},
		"result, past the limit on 502":     {http.StatusBadGateway, "300", true, past, maxRetryAfter},
		"result, 504 past the cap":          {http.StatusGatewayTimeout, "86400", true, past, maxRetryAfter},
		"result, malformed value":           {http.StatusBadGateway, "soon", true, past, 32 * time.Second},
		"result, shorter than the backoff":  {http.StatusBadGateway, "1", true, past, 32 * time.Second},
		"live output keeps its own backoff": {http.StatusBadGateway, "300", false, 0, time.Second},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &answering{status: tt.status, retryAfter: tt.retryAfter}
				reporter := NewReporter(0, &Session{Client: &http.Client{Transport: server}})

				for _, queued := range []int{0, resultMaxBytes} {
					newRequestQueue()
					Rqueue.queue.resultBytes = queued

					reporter.query(t.Context(), PriorityEntry{
						method: http.MethodPost, url: "/report", data: &protocol.CommandResponse{Result: "x"}, size: 1,
						retry: RetryLimit, keep: tt.keep, attempt: tt.attempt,
					})

					assert.Equal(t, tt.want, time.Until(getOne(t).due), "with %d bytes of results queued", queued)
				}
			})
		})
	}
}

type unreachable struct{ dials int }

func (u *unreachable) RoundTrip(*http.Request) (*http.Response, error) {
	u.dials++
	return nil, syscall.ECONNREFUSED
}

func TestReporter_GivenUnreachableServer_WhenResultIsSent_ThenItKeepsItsRetries(t *testing.T) {
	reporter, _ := newTestReporter(t, func(http.ResponseWriter, *http.Request) {})
	transport := &unreachable{}
	reporter.session.Client = &http.Client{Transport: transport}
	newRequestQueue()
	Rqueue.PostResult("/fin", &protocol.CommandResponse{}, 10)

	reporter.query(t.Context(), getOne(t))

	require.Equal(t, 1, transport.dials, "the request must reach the transport")
	assert.Equal(t, RetryLimit, getOne(t).retry)
}

func TestReporter_GivenRequestThatKeepsFailing_WhenRetried_ThenItIsDroppedAtTheLimit(t *testing.T) {
	tests := map[string]struct {
		status int
		post   func()
		sends  int32
	}{
		"result refused with 400":    {http.StatusBadRequest, func() { Rqueue.PostResult("/fin", &protocol.CommandResponse{}, 10) }, 1},
		"result forbidden":           {http.StatusForbidden, func() { Rqueue.PostResult("/fin", &protocol.CommandResponse{}, 10) }, RetryLimit + 1},
		"other report meeting a 5xx": {http.StatusInternalServerError, func() { fill(1) }, RetryLimit + 1},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			reporter, hits := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tt.status) })
			newRequestQueue()
			tt.post()

			for range RetryLimit * 2 {
				if queueSize() > 0 {
					reporter.query(t.Context(), getOne(t))
				}
			}

			assert.Equal(t, tt.sends, atomic.LoadInt32(hits))
			assert.Zero(t, queueSize())
		})
	}
}

func TestPostResult_GivenFullQueue_WhenPosted_ThenOnlyTheResultIsTaken(t *testing.T) {
	useQueueOf(t, 1)
	fill(2)
	require.Equal(t, 1, queueSize(), "an ordinary report is dropped by a full queue")

	Rqueue.PostResult("/fin", &protocol.CommandResponse{}, 1)

	require.Equal(t, 2, queueSize())
	assert.Equal(t, "/fin", getOne(t).url)
}

func TestReporter_GivenResultsPastTheByteLimit_WhenServerRecoversWithinTheRetryLimit_ThenAllArriveWhole(t *testing.T) {
	const results = resultMaxBytes>>20 + 1
	output := strings.Repeat("x", 1<<20)
	var failing atomic.Bool
	failing.Store(true)
	whole := map[string]bool{} // requests run one at a time
	reporter, _ := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		if failing.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var got protocol.CommandResponse
		if json.NewDecoder(r.Body).Decode(&got) == nil && got.Result == output {
			whole[r.URL.Path] = true
		}
	})
	newRequestQueue()
	for i := range results {
		Rqueue.PostResult(fmt.Sprintf("/fin/%d", i), &protocol.CommandResponse{Result: output}, 1)
	}

	for range results {
		result := getOne(t)
		result.attempt = RetryLimit - 1 // the next failure is the last one another report would survive
		result.priority = 2             // behind the results still to be sent
		reporter.query(t.Context(), result)
	}
	failing.Store(false)
	for range results {
		reporter.query(t.Context(), getOne(t))
	}

	assert.Len(t, whole, results)
}

// answering replies to every request with a status and a Retry-After, without a network.
type answering struct {
	status     int
	retryAfter string
	got        [][]byte // the body of each request
}

func (a *answering) RoundTrip(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	a.got = append(a.got, body)
	return &http.Response{StatusCode: a.status, Header: http.Header{"Retry-After": {a.retryAfter}}, Body: http.NoBody}, nil
}

func sendDue(t *testing.T, reporter *Reporter) {
	t.Helper()
	for {
		entry, _, ok := Rqueue.queue.Next(time.Now())
		if !ok {
			return
		}
		reporter.query(t.Context(), entry)
	}
}

func TestReporter_GivenLongRetryAfterOn502_WhenResultsKeepArriving_ThenOnlyResultsStillInTheirRetriesPassTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const every, size, retries = 2 * time.Second, 1 << 20, 32 * time.Second
		server := &answering{status: http.StatusBadGateway, retryAfter: "300"}
		reporter := NewReporter(0, &Session{Client: &http.Client{Transport: server}})
		newRequestQueue()
		output, most := strings.Repeat("x", size), 0

		for range 7 * time.Minute / every { // the retries and one Retry-After, then the results fail again
			Rqueue.PostResult("/fin", &protocol.CommandResponse{Result: output}, 10)
			sendDue(t, reporter)
			server.got = nil
			most = max(most, Rqueue.queue.resultBytes)
			time.Sleep(every)
		}

		assert.LessOrEqual(t, most, resultMaxBytes+int(retries/every)*size)
	})
}

func TestReporter_GivenLongRetryAfterOn502_WhenServerRecoversWithin31Seconds_ThenTheResultArrivesWholeByThen(t *testing.T) {
	for name, others := range map[string]int{"empty queue": 0, "queue at the byte limit": resultMaxBytes >> 20} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &answering{status: http.StatusBadGateway, retryAfter: "300"}
				reporter := NewReporter(0, &Session{Client: &http.Client{Transport: server}})
				newRequestQueue()
				output := strings.Repeat("x", 1<<20)
				for range others { // they wait for the whole test
					require.NoError(t, Rqueue.Requeue(PriorityEntry{keep: true, size: 1 << 20, due: time.Now().Add(time.Hour)}))
				}
				Rqueue.PostResult("/fin", &protocol.CommandResponse{Result: output}, 10)

				for second := range 32 {
					if second == 31 {
						server.status = http.StatusOK
					}
					sendDue(t, reporter)
					time.Sleep(time.Second)
				}

				require.Equal(t, RetryLimit+1, len(server.got), "sent at 0, 1, 3, 7, 15 and 31 seconds")
				var last protocol.CommandResponse
				require.NoError(t, json.Unmarshal(server.got[RetryLimit], &last))
				assert.True(t, last.Result == output, "the output must be whole")
				assert.Equal(t, others, queueSize(), "only the other results are left")
			})
		})
	}
}

func TestRequeue_GivenRoomUnderTheByteLimit_WhenAResultPastTheRetryLimitReturns_ThenItStaysWhole(t *testing.T) {
	newRequestQueue()
	response := &protocol.CommandResponse{Result: strings.Repeat("x", 1<<20)}
	Rqueue.queue.resultBytes = resultMaxBytes - len(response.Result)

	require.NoError(t, Rqueue.Requeue(PriorityEntry{keep: true, attempt: RetryLimit + 1, data: response, size: len(response.Result)}))

	assert.Same(t, response, getOne(t).data)
}

func TestRequeue_GivenResultsAtTheByteLimit_WhenAResultPastTheRetryLimitReturns_ThenItsOutputIsShortenedOnce(t *testing.T) {
	newRequestQueue()
	output := "start" + strings.Repeat("x", 1<<20-8) + "end"
	posted := &protocol.CommandResponse{Result: output, ExitCode: 3, ElapsedTime: 2}
	Rqueue.PostResult("/fin", posted, 0)
	result := getOne(t)
	result.attempt = RetryLimit + 1
	for range resultMaxBytes >> 20 {
		Rqueue.PostResult("/other", &protocol.CommandResponse{Result: output}, 1)
	}
	require.Equal(t, resultMaxBytes, Rqueue.queue.resultBytes)

	require.NoError(t, Rqueue.Requeue(result))
	once := getOne(t)
	require.NoError(t, Rqueue.Requeue(once))
	twice := getOne(t)

	require.Equal(t, "/fin", twice.url)
	got := once.data.(*protocol.CommandResponse)
	assert.Less(t, len(got.Result), 2*shortResultBytes)
	assert.Equal(t, len(got.Result), once.size, "the queue must count what the result still holds")
	assert.True(t, strings.HasPrefix(got.Result, "start"))
	assert.True(t, strings.HasSuffix(got.Result, "end"))
	assert.Equal(t, 3, got.ExitCode)
	assert.Equal(t, output, posted.Result, "the caller's response must not change")
	assert.Equal(t, got.Result, twice.data.(*protocol.CommandResponse).Result, "a second return must not cut it again")
	assert.Zero(t, Rqueue.queue.Bytes(), "results must not take the room of live chunks")

	for queueSize() > 0 {
		assert.Len(t, getOne(t).data.(*protocol.CommandResponse).Result, len(output), "a result already queued stays whole")
	}
	assert.Zero(t, Rqueue.queue.resultBytes)
}

func TestReporter_GivenReportThatPanics_WhenProcessed_ThenTheReporterGoesOnAfterAPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reporter := NewReporter(0, &Session{})
		broken := PriorityEntry{method: http.MethodPost, url: "/x", data: ReportBody(func(context.Context, string) any { panic("broken") })}
		start := time.Now()

		require.NotPanics(t, func() { reporter.processEntry(t.Context(), broken) })

		assert.Equal(t, panicPause, time.Since(start), "a reporter that always panics must not spin")
	})
}

func TestFailedResponseDiagnostic(t *testing.T) {
	old := log.Logger
	t.Cleanup(func() { log.Logger = old })
	var logs bytes.Buffer
	log.Logger = zerolog.New(&logs).Level(zerolog.InfoLevel)
	body := `{"code":"bad_1","detail":"response fixture"}`
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, body)
	}
	reporter, _ := newTestReporter(t, handler)
	reporter.query(t.Context(), PriorityEntry{method: http.MethodPost, url: "/report", data: "data"})
	assert.NotContains(t, logs.String(), "response fixture")
	assert.Contains(t, logs.String(), `"status":400`)
	assert.Contains(t, logs.String(), `"size":44`)
	assert.Contains(t, logs.String(), `"code":"bad_1"`)
	log.Logger = zerolog.New(&logs)
	long := strings.Repeat("a", 201)
	FailedResponse(400, []byte(long)).Msg("failure")
	assert.Contains(t, logs.String(), protocol.Preview(long))
	assert.NotContains(t, logs.String(), long)
}

func TestResponseFields(t *testing.T) {
	old := log.Logger
	t.Cleanup(func() { log.Logger = old })
	const secret = "fixture value"
	var output bytes.Buffer
	log.Logger = zerolog.New(&output).Level(zerolog.InfoLevel)
	boundary := strings.Repeat("a", 64)
	FailedResponse(400, []byte(`{"code":"`+boundary+`","detail":"other"}`)).Msg("failure")
	assert.Contains(t, output.String(), `"code":"`+boundary+`"`)
	assert.NotContains(t, output.String(), "fields")
	output.Reset()
	FailedResponse(400, []byte(`{"name":{"code":"nested"},"invalid!":"value"}`)).Msg("failure")
	assert.Contains(t, output.String(), `"fields":["name"]`)
	assert.NotContains(t, output.String(), "nested")
	for _, code := range []any{nil, 12, "", "bad code", "A", "x-", strings.Repeat("a", 65)} {
		var logs bytes.Buffer
		log.Logger = zerolog.New(&logs).Level(zerolog.InfoLevel)
		body, err := json.Marshal(map[string]any{
			"code": code, "a": secret, "b": 2, "c": 3, "d": 4, "e": 5, "f": 6,
			"bad-name": secret, strings.Repeat("b", 65): secret, "nested": map[string]string{"code": "hidden"},
		})
		require.NoError(t, err)
		FailedResponse(400, body).Msg("failure")
		var entry struct {
			Fields []string `json:"fields"`
			Code   string   `json:"code"`
		}
		require.NoError(t, json.Unmarshal(logs.Bytes(), &entry))
		assert.Empty(t, entry.Code)
		assert.Len(t, entry.Fields, 5)
		for _, field := range entry.Fields {
			assert.Contains(t, []string{"code", "a", "b", "c", "d", "e", "f", "nested"}, field)
		}
		assert.NotContains(t, logs.String(), secret)
	}
}
