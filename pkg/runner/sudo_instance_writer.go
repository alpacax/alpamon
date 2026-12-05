package runner

import (
	"sync/atomic"
	"time"

	"github.com/alpacax/alpamon/v2/internal/safego"
)

type sudoFinalWrite struct {
	response  SudoApprovalResponse
	closeOnly bool
}

type sudoInterimWrite struct {
	hold   *sudoHold
	result chan sudoInterimResult
}

type sudoInterimResult struct {
	written bool
	err     error
}

// A request has a reserved final slot. The winner of the map take owns it,
// so publishing a verdict never waits for this instance's socket.
type sudoInstanceWriter struct {
	final    chan sudoFinalWrite
	interim  chan sudoInterimWrite
	finished chan struct{}
	err      error
	selected atomic.Bool
	takenAt  time.Time
}

func (am *AuthManager) startSudoWriter(req *SudoRequest) {
	writer := &sudoInstanceWriter{
		final: make(chan sudoFinalWrite, 1), interim: make(chan sudoInterimWrite),
		finished: make(chan struct{}),
	}
	req.writer = writer
	safego.Go("sudo instance writer", func() {
		defer close(writer.finished)
		defer am.signalCompletion(req)
		defer req.closeConnection()
		var partialInterim error
		for {
			select {
			case interim := <-writer.interim:
				if writer.selected.Load() {
					interim.result <- sudoInterimResult{}
					continue
				}
				written, partial, err := writeSudoInterim(req, interim.hold)
				if partial {
					partialInterim = err
					req.closeConnection()
				}
				interim.result <- sudoInterimResult{written, err}
			case final := <-writer.final:
				if partialInterim != nil {
					writer.err = partialInterim
				} else {
					am.mu.RLock()
					stopping := am.sudoStopped
					am.mu.RUnlock()
					if stopping && (final.closeOnly || final.response.Approved) {
						final = sudoFinalWrite{response: sudoApprovalResponse(req.Request, false, "Service shutdown", "")}
					}
					if !final.closeOnly {
						writer.err = am.deliverVerdict(req, final.response)
					}
				}
				return
			}
		}
	}, nil)
}

func (req *SudoRequest) selectFinalWrite() {
	if writer := req.writer; writer != nil {
		writer.takenAt = time.Now()
		writer.selected.Store(true)
	}
}

func (req *SudoRequest) queueFinalWrite(final sudoFinalWrite) bool {
	if req.writer == nil {
		return false
	}
	final.response.ApprovalNonce = ""
	select {
	case req.writer.final <- final:
	default:
		// The take reserves exactly one slot. A duplicate cannot replace it.
	}
	return true
}
