package scheduler

import (
	"context"
	"net/http"
	"sync"
	"time"
)

type Session struct {
	BaseURL       string
	Client        *http.Client
	Authorization string
	agentID       string
}

// Headers is a named map type for HTTP headers attached to queue entries.
type Headers map[string]string

// ReportBody builds a payload for each delivery attempt, including retries.
type ReportBody func(ctx context.Context, serverURL string) any

// queue //
type PriorityEntry struct {
	priority int
	method   string
	url      string
	data     any
	headers  *Headers
	due      time.Time
	expiry   time.Time
	retry    int
	attempt  int           // failed sends so far, which set the backoff
	extra    time.Duration // how much longer than any other report a result has waited on Retry-After
	keep     bool          // a command result: a server that is failing uses up neither its retries nor its place
	outlived bool          // a command result past the retries, or the time for them, that any other report gets
	size     int           // bytes of chunk content or command output, counted against chunkQueueMaxBytes or resultMaxBytes
}

type RequestQueue struct {
	queue *priorityQueue
	cond  *sync.Cond
}

// reporter //
type Reporter struct {
	name    string
	session *Session
}

// ReporterManager manages the lifecycle of multiple reporter goroutines
type ReporterManager struct {
	wg      *sync.WaitGroup
	cancels []func()
}
