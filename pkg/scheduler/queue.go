package scheduler

import (
	"container/heap"
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

var (
	Rqueue *RequestQueue
)

const (
	RetryLimit   = 5
	MaxQueueSize = 10 * 60 * 60 // 10 entries/second * 1h

	// chunkQueueHighWater is the depth at which chunks back off, reserving slots for other telemetry.
	chunkQueueHighWater = MaxQueueSize * 8 / 10
	// chunkQueueMaxBytes holds queued chunk data to what the high-water mark held at 4 KiB per chunk.
	chunkQueueMaxBytes = chunkQueueHighWater * 4 * 1024
	// chunkBackpressurePoll is how often a throttled chunk re-checks for room.
	chunkBackpressurePoll = 10 * time.Millisecond
	// chunkBackpressureMaxWait caps the throttle per chunk so sustained overload can't freeze a command.
	chunkBackpressureMaxWait = 2 * time.Second

	// resultReserve is the room past MaxQueueSize that only command results may take.
	resultReserve = MaxQueueSize / 10
	// resultMaxBytes is the queued output past which a result that failed more than RetryLimit times is shortened.
	resultMaxBytes = 64 << 20
	// shortResultBytes is how much output a shortened result keeps.
	shortResultBytes = 1024
)

var errQueueFull = errors.New("queue is full")

// entryHeap implements heap.Interface for PriorityEntry in the order less gives.
type entryHeap struct {
	entries []PriorityEntry
	less    func(a, b PriorityEntry) bool
}

func (h entryHeap) Len() int           { return len(h.entries) }
func (h entryHeap) Less(i, j int) bool { return h.less(h.entries[i], h.entries[j]) }
func (h entryHeap) Swap(i, j int)      { h.entries[i], h.entries[j] = h.entries[j], h.entries[i] }

func (h *entryHeap) Push(x any) {
	h.entries = append(h.entries, x.(PriorityEntry))
}

func (h *entryHeap) Pop() any {
	old := h.entries
	n := len(old)
	item := old[n-1]
	// Clear the backing-array slot so processed request data can be reclaimed.
	old[n-1] = PriorityEntry{}
	h.entries = old[:n-1]
	return item
}

func byPriority(a, b PriorityEntry) bool {
	if a.priority == b.priority {
		return a.due.Before(b.due)
	}
	return a.priority < b.priority
}

// byDue orders entries still backing off by when they become due.
func byDue(a, b PriorityEntry) bool { return a.due.Before(b.due) }

// priorityQueue is a bounded priority queue backed by container/heap.
// Entries not yet due wait in a separate heap so they never sit ahead of a due entry.
// NOT thread-safe: callers must hold RequestQueue.cond.L for all operations.
type priorityQueue struct {
	h        entryHeap
	waiting  entryHeap
	capacity int
	bytes    int // sum of size over queued chunks

	resultBytes int // sum of size over queued command results
}

func newPriorityQueue(capacity int) *priorityQueue {
	return &priorityQueue{
		h:        entryHeap{less: byPriority},
		waiting:  entryHeap{less: byDue},
		capacity: capacity,
	}
}

func (pq *priorityQueue) Offer(entry PriorityEntry) error {
	limit := pq.capacity
	if entry.keep {
		limit += resultReserve
	}
	if pq.capacity > 0 && pq.Size() >= limit {
		return errQueueFull
	}
	pq.push(entry)
	return nil
}

// push adds entry whatever the size of the queue.
func (pq *priorityQueue) push(entry PriorityEntry) {
	if entry.keep {
		if entry.attempt > RetryLimit && pq.pastResultLimit(entry.size) {
			entry = shortenResult(entry)
		}
		pq.resultBytes += entry.size
	} else {
		pq.bytes += entry.size
	}
	if entry.due.After(time.Now()) {
		heap.Push(&pq.waiting, entry)
		return
	}
	heap.Push(&pq.h, entry)
}

// pastResultLimit reports whether a result of size more bytes would take the queued output past resultMaxBytes.
func (pq *priorityQueue) pastResultLimit(size int) bool {
	return pq.resultBytes+size > resultMaxBytes
}

// shortenResult drops the middle of a result's output, so that its exit code still reaches the server.
func shortenResult(entry PriorityEntry) PriorityEntry {
	if entry.size <= 2*shortResultBytes { // small, or shortened before
		return entry
	}
	response := *entry.data.(*protocol.CommandResponse)
	response.Result = utils.TruncateMiddle(response.Result, shortResultBytes)
	entry.data, entry.size = &response, len(response.Result)
	return entry
}

// Next pops the best entry that is due at now. When none is, it reports how long until the soonest one is.
func (pq *priorityQueue) Next(now time.Time) (entry PriorityEntry, wait time.Duration, ok bool) {
	for pq.waiting.Len() > 0 && !pq.waiting.entries[0].due.After(now) {
		heap.Push(&pq.h, heap.Pop(&pq.waiting))
	}
	if pq.h.Len() > 0 {
		return pq.take(heap.Pop(&pq.h)), 0, true
	}
	if pq.waiting.Len() > 0 {
		return PriorityEntry{}, pq.waiting.entries[0].due.Sub(now), false
	}
	return PriorityEntry{}, 0, false
}

func (pq *priorityQueue) take(x any) PriorityEntry {
	entry := x.(PriorityEntry)
	if entry.keep {
		pq.resultBytes -= entry.size
	} else {
		pq.bytes -= entry.size
	}
	return entry
}

func (pq *priorityQueue) Size() int {
	return pq.h.Len() + pq.waiting.Len()
}

func (pq *priorityQueue) Bytes() int {
	return pq.bytes
}

func newRequestQueue() {
	Rqueue = &RequestQueue{
		queue: newPriorityQueue(MaxQueueSize),
		cond:  sync.NewCond(&sync.Mutex{}),
	}
}

func (rq *RequestQueue) request(method, url string, data any, priority int, due time.Time, headers Headers) {
	var h *Headers
	if len(headers) > 0 {
		h = &headers
	}
	rq.enqueue(PriorityEntry{method: method, url: url, data: data, priority: priority, due: due, headers: h})
}

// enqueue adds a new entry with a full set of retries. A zero due means now.
func (rq *RequestQueue) enqueue(entry PriorityEntry) {
	if entry.due.IsZero() {
		entry.due = time.Now()
	}
	entry.retry = RetryLimit

	rq.cond.L.Lock()
	err := rq.queue.Offer(entry)
	if err == nil {
		rq.cond.Signal()
	}
	rq.cond.L.Unlock()

	if err != nil {
		log.Error().Err(err).Msgf("Queue is full or uninitialized, dropping entry: %s", entry.url)
		return
	}
}

// Requeue re-enqueues an entry under cond.L and signals waiting reporters.
// A command result always returns to the queue, which grows by at most one entry per reporter.
func (rq *RequestQueue) Requeue(entry PriorityEntry) error {
	rq.cond.L.Lock()
	var err error
	if entry.keep {
		rq.queue.push(entry)
	} else {
		err = rq.queue.Offer(entry)
	}
	if err == nil {
		rq.cond.Signal()
	}
	rq.cond.L.Unlock()
	return err
}

// holdsResult reports whether a failed result may wait out a Retry-After that other reports ignore.
// Past resultMaxBytes, one that still has its whole output must use up its first retries without delay.
func (rq *RequestQueue) holdsResult(entry PriorityEntry) bool {
	if entry.attempt >= RetryLimit { // Requeue shortens it when needed
		return true
	}
	rq.cond.L.Lock()
	defer rq.cond.L.Unlock()
	return !rq.queue.pastResultLimit(entry.size)
}

func (rq *RequestQueue) Post(url string, data any, priority int, due time.Time) {
	rq.request(http.MethodPost, url, data, priority, due, nil)
}

// PostResult posts the final result of a command. Once queued, it stays for as long as the server
// is failing (see serverFailing), because the server records a command without one as timed out.
func (rq *RequestQueue) PostResult(url string, response *protocol.CommandResponse, priority int) {
	rq.enqueue(PriorityEntry{method: http.MethodPost, url: url, data: response, size: len(response.Result), priority: priority, keep: true})
}

func (rq *RequestQueue) PostWithHeaders(url string, data any, priority int, due time.Time, headers Headers) {
	rq.request(http.MethodPost, url, data, priority, due, headers)
}

// PostChunk enqueues a chunk to be dropped past expiry, throttling the command while the queue is full in entries or chunk bytes.
// It drops the chunk on ctx cancellation or past maxWait; a ctx deadline alone keeps polling.
func (rq *RequestQueue) PostChunk(ctx context.Context, url string, chunk *protocol.CommandChunk, priority int, expiry time.Time) {
	rq.postChunk(ctx, url, chunk, len(chunk.Content), priority, expiry, chunkQueueHighWater, chunkQueueMaxBytes, chunkBackpressurePoll, chunkBackpressureMaxWait)
}

func (rq *RequestQueue) postChunk(ctx context.Context, url string, data any, size, priority int, expiry time.Time, highWater, maxBytes int, poll, maxWait time.Duration) {
	start := time.Now()

	for {
		rq.cond.L.Lock()
		room := rq.queue.Size() < highWater && rq.queue.Bytes()+size <= maxBytes
		rq.cond.L.Unlock()

		if room {
			// No ctx.Err() check: a timed-out command's final flush arrives past its deadline, and expiry bounds delivery instead.
			rq.enqueue(PriorityEntry{method: http.MethodPost, url: url, data: data, size: size, priority: priority, expiry: expiry})
			return
		}
		if errors.Is(ctx.Err(), context.Canceled) || time.Since(start) >= maxWait {
			log.Warn().Str("url", url).Msg("Chunk dropped under sustained backpressure")
			return
		}
		done := ctx.Done()
		// Past its deadline Done() stays closed; selecting on it would busy-spin.
		if ctx.Err() != nil {
			done = nil
		}
		select {
		case <-done:
		case <-time.After(poll):
		}
	}
}

func (rq *RequestQueue) Patch(url string, data any, priority int, due time.Time) {
	rq.request(http.MethodPatch, url, data, priority, due, nil)
}

func (rq *RequestQueue) PatchWithHeaders(url string, data any, priority int, due time.Time, headers Headers) {
	rq.request(http.MethodPatch, url, data, priority, due, headers)
}

func (rq *RequestQueue) Put(url string, data any, priority int, due time.Time) {
	rq.request(http.MethodPut, url, data, priority, due, nil)
}

func (rq *RequestQueue) DeleteWithHeaders(url string, data any, priority int, due time.Time, headers Headers) {
	rq.request(http.MethodDelete, url, data, priority, due, headers)
}
