package scheduler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/config"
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

			for range failures {
				reporter.query(t.Context(), getOne(t))
				require.Equal(t, 1, queueSize(), "a failing server must not drop the result")
				wait := time.Until(Rqueue.queue.waiting.entries[0].due)
				require.LessOrEqual(t, wait, time.Second<<maxBackoffDoublings, "the backoff must stay bounded")
			}
			reporter.query(t.Context(), getOne(t))

			assert.EqualValues(t, 1, delivered.Load())
			assert.Zero(t, queueSize(), "a delivered result must not be sent again")
		})
	}
}

func TestReporter_GivenUnreachableServer_WhenResultIsSent_ThenItKeepsItsRetries(t *testing.T) {
	reporter, _ := newTestReporter(t, func(http.ResponseWriter, *http.Request) {})
	reporter.session.BaseURL = "http://127.0.0.1:1"
	newRequestQueue()
	Rqueue.PostResult("/fin", &protocol.CommandResponse{}, 10)

	reporter.query(t.Context(), getOne(t))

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

func TestPostResult_GivenResultsAtTheByteLimit_WhenMoreArrive_ThenOnlyTheirOutputIsShortened(t *testing.T) {
	newRequestQueue()
	output := "start" + strings.Repeat("x", 1<<20-8) + "end"
	const full = resultMaxBytes >> 20
	for range full {
		Rqueue.PostResult("/fin", &protocol.CommandResponse{Result: output}, 1)
	}
	require.Equal(t, resultMaxBytes, Rqueue.queue.resultBytes)
	posted := &protocol.CommandResponse{Result: output, ExitCode: 3, ElapsedTime: 2}

	Rqueue.PostResult("/late", posted, 0)
	Rqueue.PostResult("/small", &protocol.CommandResponse{Result: "ok"}, 0)

	late := getOne(t)
	require.Equal(t, "/late", late.url)
	got := late.data.(*protocol.CommandResponse)
	assert.Less(t, len(got.Result), 2*shortResultBytes)
	assert.True(t, strings.HasPrefix(got.Result, "start"))
	assert.True(t, strings.HasSuffix(got.Result, "end"))
	assert.Equal(t, 3, got.ExitCode)
	assert.Equal(t, output, posted.Result, "the caller's response must not change")
	assert.Equal(t, "ok", getOne(t).data.(*protocol.CommandResponse).Result)
	assert.Equal(t, output, getOne(t).data.(*protocol.CommandResponse).Result, "a result already queued stays whole")
	assert.Zero(t, Rqueue.queue.Bytes(), "results must not take the room of live chunks")

	for queueSize() > 0 {
		getOne(t)
	}
	assert.Zero(t, Rqueue.queue.resultBytes)
}

func TestRequeue_GivenResultsAtTheByteLimit_WhenAResultReturns_ThenItIsShortenedOnce(t *testing.T) {
	newRequestQueue()
	output := strings.Repeat("x", 1<<20)
	Rqueue.PostResult("/fin", &protocol.CommandResponse{Result: output}, 0)
	result := getOne(t)
	for range resultMaxBytes >> 20 {
		Rqueue.PostResult("/other", &protocol.CommandResponse{Result: output}, 1)
	}

	require.NoError(t, Rqueue.Requeue(result))
	once := getOne(t)
	require.NoError(t, Rqueue.Requeue(once))
	twice := getOne(t)

	require.Equal(t, "/fin", twice.url)
	shortened := once.data.(*protocol.CommandResponse).Result
	assert.Less(t, len(shortened), 2*shortResultBytes)
	assert.Equal(t, shortened, twice.data.(*protocol.CommandResponse).Result, "a second return must not cut it again")
}
