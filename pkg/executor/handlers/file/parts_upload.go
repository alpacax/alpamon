package file

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/alpacax/alpamon/v2/internal/retry"
	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

// partResponseLimit is how much of a storage response is read, which is only
// done to reuse the connection.
const partResponseLimit = 64 << 10

var errSourceChanged = errors.New("the file changed while it was being uploaded")

// uploadInParts sends size bytes of src to storage in the parts the server
// asks for, and returns what it sent. It holds one part in memory. It owns
// src.Close(), whose error can be the only sign that a demoted read failed.
// currentSize looks up the source's size again.
//
// Unless the server confirmed the whole file, every way out asks the server to drop the parts.
func (h *FileHandler) uploadInParts(ctx context.Context, args *common.CommandArgs, src io.ReadCloser, size int64, currentSize func() (int64, error)) (report *partsReport, err error) {
	closed := false
	closeSource := func() error {
		closed = true
		return src.Close()
	}
	defer func() {
		if !closed {
			_ = src.Close()
		}
	}()

	api := partsAPI{h.apiSession, args.URL}
	if api.session == nil {
		return nil, errors.New("API session not available")
	}
	defer func() {
		if err == nil {
			return
		}
		if abortErr := api.abort(); abortErr != nil {
			log.Warn().Err(abortErr).Msg("Failed to abort an upload in parts; the server drops it later")
		}
	}()

	var plan partsPlan
	if err := retryTransfer(ctx, transferRetries, func() (err error) {
		plan, err = api.start(ctx, size)
		return err
	}); err != nil {
		return nil, err
	}
	restartTransferLimit(ctx, sizeLimit(size))

	source := transferio.Reader(ctx, src, transferProgress(ctx))
	digest := newPartsDigest(plan.PartSize)
	buffer := make([]byte, min(plan.PartSize, size))
	for number := int64(1); number <= plan.PartCount; number++ {
		part := buffer[:min(plan.PartSize, size-digest.size)]
		if _, err := io.ReadFull(source, part); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				// A demoted read that failed also ends early, and says why.
				if err := closeSource(); err != nil {
					return nil, err
				}
				return nil, errSourceChanged
			}
			return nil, fmt.Errorf("read the file: %w", err)
		}
		if err := sendPart(ctx, api, number, part, digest.addPart(part)); err != nil {
			return nil, fmt.Errorf("send part %d of %d: %w", number, plan.PartCount, err)
		}
	}

	if n, err := io.ReadFull(source, make([]byte, 1)); n > 0 {
		return nil, errSourceChanged
	} else if err != io.EOF {
		return nil, fmt.Errorf("read the file: %w", err)
	}
	if err := closeSource(); err != nil {
		return nil, err
	}
	if now, err := currentSize(); err != nil {
		return nil, err
	} else if now != size {
		return nil, errSourceChanged
	}

	if err := completeParts(ctx, api); err != nil {
		return nil, err
	}
	return digest.report(), nil
}

// sendPart sends one part, with a new URL for every try because the last one
// may be what storage refused.
func sendPart(ctx context.Context, api partsAPI, number int64, part, sha256 []byte) error {
	return retryTransfer(ctx, transferRetries, func() error {
		target, err := api.partTarget(ctx, number, int64(len(part)), sha256)
		if err != nil {
			return err
		}
		if err := putPart(ctx, target, part); err != nil {
			log.Debug().Err(err).Int64("part", number).Msg("Failed to send a part")
			return err
		}
		return nil
	})
}

func putPart(ctx context.Context, target partTarget, part []byte) error {
	var bodies sync.WaitGroup
	defer bodies.Wait() // the next part goes into the same memory
	ctx, guard, stop := newStallGuard(ctx)
	defer stop()
	progress := transferProgress(ctx)
	moved := func() {
		guard.touch()
		if progress != nil {
			progress(1)
		}
	}
	body := func() io.ReadCloser {
		bodies.Add(1)
		return watchedBody{bytes.NewReader(part), moved, sync.OnceFunc(bodies.Done)}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target.URL, nil)
	if err != nil {
		return retry.Permanent(errors.New("the server sent an invalid storage URL"))
	}
	req.Body = body()
	// Lets the transport replace an idle connection the store has just closed.
	req.GetBody = func() (io.ReadCloser, error) { return body(), nil }
	req.ContentLength = int64(len(part))
	for name, value := range target.Headers {
		// The length comes from the body, and Host is not an ordinary header in Go.
		if strings.EqualFold(name, "Host") {
			req.Host = value
		} else if !strings.EqualFold(name, "Content-Length") {
			req.Header.Set(name, value)
		}
	}

	client := fileHTTPClient()
	client.CheckRedirect = func(next *http.Request, _ []*http.Request) error {
		// The client has already asked for the body of a request it now drops.
		if next.Body != nil {
			_ = next.Body.Close()
		}
		return http.ErrUseLastResponse
	}
	resp, err := client.Do(req)
	if err != nil {
		return utils.HostOnlyURLError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.CopyN(io.Discard, resp.Body, partResponseLimit)
	if resp.StatusCode/100 == 2 {
		moved()
		return nil
	}

	if status := resp.StatusCode; status == http.StatusBadRequest || status == http.StatusForbidden {
		// Stores disagree on which of the two an expired URL gets.
		return fmt.Errorf("storage answered with status %d", status)
	}
	return statusError("storage", resp.StatusCode, resp.Header)
}

// completeParts asks the server to join the parts and waits until it has. The
// wait moves no bytes, so only the transfer's own limit bounds it.
func completeParts(ctx context.Context, api partsAPI) error {
	if w, ok := ctx.Value(idleWatchdogKey{}).(*idleWatchdog); ok {
		w.stop()
	}
	for delay := completePollDelay; ; delay = min(delay*2, completePollMaxDelay) {
		var done bool
		var wait time.Duration
		if err := retryTransfer(ctx, completeRetries, func() (err error) {
			done, wait, err = api.complete(ctx)
			return err
		}); err != nil || done {
			return err
		}
		if err := sleep(ctx, max(delay, wait)); err != nil {
			return err
		}
	}
}
