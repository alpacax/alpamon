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
	size     int // chunk content bytes, counted against chunkQueueMaxBytes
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
