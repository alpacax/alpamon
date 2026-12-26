package file

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/alpacax/alpamon/v2/internal/retry"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/utils"
)

// This file holds everything a transfer in parts says to Alpacon, apart from
// the command fields in common.Multipart and the stat payload.

const (
	// defaultPartsThreshold is the size from which a file is sent in parts when
	// the server names none.
	defaultPartsThreshold = 100 << 20
	// maxPartSize bounds the memory one transfer may take.
	maxPartSize = 512 << 20
	// maxPartCount is the most parts S3 accepts in one object.
	maxPartCount = 10_000

	partsAPITimeout   = 20 * time.Second
	partsAbortTimeout = 10 * time.Second
	partsAbortTries   = 2

	// transferRetries is how often one part, or one stretch of a download that
	// brought nothing, is tried again.
	transferRetries = 5
	// completeRetries is larger because the content is already in storage.
	completeRetries = 10
	firstRetryDelay = time.Second
	// maxRetryDelay stays under the idle limit, which ends the whole transfer.
	maxRetryDelay = 30 * time.Second

	completePollDelay    = 2 * time.Second
	completePollMaxDelay = 15 * time.Second
)

// partsAPI speaks for one transfer. base is the transfer's URL from the command.
type partsAPI struct {
	session common.APISession
	base    string
}

// start opens an upload in parts for a file of size bytes.
func (a partsAPI) start(ctx context.Context, size int64) (partsPlan, error) {
	var plan partsPlan
	_, _, err := a.call(ctx, "multipart/", map[string]int64{"size": size}, &plan)
	if err != nil {
		return plan, fmt.Errorf("start the upload: %w", err)
	}
	if err := plan.check(size); err != nil {
		return plan, retry.Permanent(err)
	}
	return plan, nil
}

// partTarget asks where to send part number, which holds size bytes hashing to sha256.
func (a partsAPI) partTarget(ctx context.Context, number, size int64, sha256 []byte) (partTarget, error) {
	type part struct {
		Number int64  `json:"number"`
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	}
	var response struct {
		Parts []partTarget `json:"parts"`
	}
	request := map[string][]part{"parts": {{number, size, fmt.Sprintf("%x", sha256)}}}
	if _, _, err := a.call(ctx, "parts/", request, &response); err != nil {
		return partTarget{}, fmt.Errorf("get the part URL: %w", err)
	}
	if len(response.Parts) != 1 || response.Parts[0].Number != number {
		return partTarget{}, retry.Permanent(errors.New("get the part URL: the server answered for another part"))
	}
	target := response.Parts[0]
	if err := checkStorageURL(target.URL); err != nil {
		return partTarget{}, retry.Permanent(fmt.Errorf("get the part URL: %w", err))
	}
	return target, nil
}

// complete asks the server to join the parts. It reports false while the
// server is still at it; the same request then asks again after the wait.
func (a partsAPI) complete(ctx context.Context) (done bool, wait time.Duration, err error) {
	status, header, err := a.call(ctx, "multipart/complete/", struct{}{}, nil)
	if err != nil {
		return false, 0, fmt.Errorf("complete the upload: %w", err)
	}
	return status != http.StatusAccepted, retryAfter(header), nil
}

// abort asks the server to drop the parts sent so far. It is safe to repeat,
// and takes no context because the transfer's own may have ended.
func (a partsAPI) abort() error {
	var err error
	for range partsAbortTries {
		var status int
		_, status, err = a.session.Delete(a.base+"multipart/", nil, partsAbortTimeout)
		if err == nil && status/100 == 2 {
			return nil
		}
		if err == nil {
			err = fmt.Errorf("the server answered with status %d", status)
			if !retryableStatus(status) {
				return err
			}
		}
	}
	return utils.HostOnlyURLError(err)
}

// downloadURL asks for a new URL of an uploaded object, to replace an expired one.
func (a partsAPI) downloadURL(ctx context.Context) (string, error) {
	var response struct {
		URL string `json:"url"`
	}
	if _, _, err := a.call(ctx, "agent-link/", struct{}{}, &response); err != nil {
		return "", fmt.Errorf("renew the download URL: %w", err)
	}
	if err := checkStorageURL(response.URL); err != nil {
		return "", retry.Permanent(fmt.Errorf("renew the download URL: %w", err))
	}
	return response.URL, nil
}

func (a partsAPI) call(ctx context.Context, path string, request, response any) (int, http.Header, error) {
	if a.session == nil {
		return 0, nil, retry.Permanent(errors.New("API session not available"))
	}
	body, status, header, err := a.session.PostWithContext(ctx, a.base+path, request, partsAPITimeout)
	if err != nil {
		return status, header, utils.HostOnlyURLError(err)
	}
	if status/100 != 2 {
		return status, header, statusError("the server", status, header)
	}
	if response != nil {
		// The body may hold signed URLs, which a decoding error could quote.
		if json.Unmarshal(body, response) != nil {
			return status, header, retry.Permanent(errors.New("the server sent an unreadable answer"))
		}
	}
	return status, header, nil
}

// partsPlan is how the server wants a file divided.
type partsPlan struct {
	PartSize  int64 `json:"part_size"`
	PartCount int64 `json:"part_count"`
}

func (p partsPlan) check(size int64) error {
	if p.PartSize <= 0 || p.PartSize > maxPartSize || p.PartCount > maxPartCount || p.PartCount != partCount(size, p.PartSize) {
		return fmt.Errorf("the server sent an unusable plan for %d bytes: %d parts of %d bytes", size, p.PartCount, p.PartSize)
	}
	return nil
}

// partTarget is where one part goes. The URL is signed for that part's length
// and SHA-256.
type partTarget struct {
	Number  int64             `json:"number"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
}

// delayedError carries how long the other side asked to wait.
type delayedError struct {
	error
	after time.Duration
}

func (e delayedError) Unwrap() error { return e.error }

// checkStorageURL accepts an absolute HTTP URL. Its error does not quote the
// URL, which carries a signature.
func checkStorageURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" && parsed.Scheme != "http" || parsed.Hostname() == "" || parsed.User != nil {
		return errors.New("the server sent an invalid storage URL")
	}
	return nil
}

// statusError is the failure of a request who refused with status.
func statusError(who string, status int, header http.Header) error {
	err := fmt.Errorf("%s answered with status %d", who, status)
	if retryableStatus(status) {
		return delayedError{err, retryAfter(header)}
	}
	return retry.Permanent(err)
}

func retryableStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status/100 == 5
}

func retryAfter(header http.Header) time.Duration {
	return utils.ParseRetryAfter(header.Get("Retry-After"), time.Now(), maxRetryDelay)
}

// retryTransfer runs try until it succeeds, fails for good, or has failed
// retries times more than once. A canceled ctx ends it with the cause.
func retryTransfer(ctx context.Context, retries int, try func() error) error {
	for failed := 1; ; failed++ {
		err := try()
		if err == nil {
			return nil
		}
		if err := waitToRetry(ctx, retries, failed, err); err != nil {
			return err
		}
	}
}

// waitToRetry waits after the given number of failures in a row, the last of
// them err. It returns an error when there is nothing left to wait for.
func waitToRetry(ctx context.Context, retries, failed int, err error) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if _, ok := errors.AsType[*retry.PermanentError](err); ok {
		return err
	}
	if failed > retries {
		return fmt.Errorf("gave up after %d attempts: %w", failed, err)
	}
	delay := min(firstRetryDelay<<(failed-1), maxRetryDelay)
	if delayed, ok := errors.AsType[delayedError](err); ok {
		delay = max(delay, delayed.after)
		if progress := transferProgress(ctx); progress != nil && delayed.after > 0 {
			// The other side answered and asked for this wait, so it is not idle time.
			progress(1)
			defer progress(1)
		}
	}
	return sleep(ctx, delay)
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-timer.C:
		return nil
	}
}
