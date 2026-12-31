package file

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/alpacax/alpamon/v2/internal/retry"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/rs/zerolog/log"
)

var partsSHA256Pattern = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=-[1-9][0-9]{0,4}$`)

// partsDownload reads an object that was uploaded in parts, and continues where
// it stopped when the connection drops. It opens the first connection on the
// first Read, and returns io.EOF only after the content matched the digest the
// server sent, so a reader that ends without an error has the right bytes.
type partsDownload struct {
	ctx    context.Context
	open   func(ctx context.Context, url string, header http.Header) (*http.Response, error)
	api    partsAPI
	url    string
	object common.Multipart

	digest *partsDigest
	etag   string
	failed int // failures since the last byte
	err    error

	body  io.ReadCloser
	guard *stallGuard
	stop  context.CancelFunc
}

func (h *FileHandler) newPartsDownload(ctx context.Context, args *common.CommandArgs) *partsDownload {
	return &partsDownload{
		ctx:    ctx,
		open:   h.requestContent,
		api:    partsAPI{h.apiSession, args.URL},
		url:    args.Content,
		object: args.Multipart,
		digest: newPartsDigest(args.PartSize),
	}
}

func (d *partsDownload) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for d.err == nil {
		if d.digest.size == d.object.DeclaredSize {
			d.err = d.verify()
			break
		}
		if d.body == nil {
			if err := d.connect(); err != nil {
				d.fail(err)
				continue
			}
		}
		if rest := d.object.DeclaredSize - d.digest.size; int64(len(p)) > rest {
			p = p[:rest]
		}
		d.guard.touch()
		n, err := d.body.Read(p)
		d.guard.pause()
		if n > 0 {
			_, _ = d.digest.Write(p[:n])
			d.failed = 0
		}
		if err != nil && d.digest.size < d.object.DeclaredSize {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			d.fail(fmt.Errorf("read from storage: %w", err))
		}
		if n > 0 {
			return n, nil
		}
	}
	return 0, d.err
}

// fail drops the connection and waits before the next one, or ends the
// download when no other would help.
func (d *partsDownload) fail(err error) {
	d.disconnect()
	d.failed++
	log.Debug().Err(err).Int64("offset", d.digest.size).Int("failed", d.failed).Msg("File download was interrupted")
	d.err = waitToRetry(d.ctx, transferRetries, d.failed, err)
}

func (d *partsDownload) verify() error {
	d.disconnect()
	d.digest.finish()
	if got := d.digest.partsSHA256(); got != d.object.PartsSHA256 {
		return fmt.Errorf("the received file does not match its digest: got %s, want %s", got, d.object.PartsSHA256)
	}
	return io.EOF
}

// connect requests the bytes from the current offset on.
func (d *partsDownload) connect() (err error) {
	offset := d.digest.size
	header := http.Header{}
	// Go would otherwise ask for gzip and undo it, which moves every offset.
	header.Set("Accept-Encoding", "identity")
	if d.etag != "" {
		header.Set("If-Match", d.etag)
	}
	if offset > 0 {
		header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	ctx, guard, stop := newStallGuard(d.ctx)
	resp, err := d.open(ctx, d.url, header)
	guard.pause()
	if err != nil {
		stop()
		return err
	}
	if err := d.accept(resp, offset); err != nil {
		_ = resp.Body.Close()
		stop()
		return err
	}
	d.body, d.guard, d.stop = resp.Body, guard, stop
	return nil
}

// accept checks that resp carries exactly the bytes that are missing.
func (d *partsDownload) accept(resp *http.Response, offset int64) error {
	refused := func(format string, args ...any) error {
		return retry.Permanent(fmt.Errorf("read from storage: "+format, args...))
	}
	switch status := resp.StatusCode; {
	case status == http.StatusBadRequest || status == http.StatusForbidden:
		// Stores disagree on which of the two an expired URL gets.
		url, err := d.api.downloadURL(d.ctx)
		if err != nil {
			return err
		}
		d.url = url
		return fmt.Errorf("read from storage: status %d", status)
	case retryableStatus(status):
		return delayedError{fmt.Errorf("read from storage: status %d", status), retryAfter(resp.Header)}
	case status == http.StatusPreconditionFailed:
		return refused("the file changed during the download")
	case offset > 0 && status == http.StatusOK:
		return refused("the connection dropped and storage cannot continue from byte %d", offset)
	case offset == 0 && status != http.StatusOK, offset > 0 && status != http.StatusPartialContent:
		return refused("status %d", status)
	}

	size := d.object.DeclaredSize
	if resp.ContentLength != size-offset {
		return refused("%d bytes offered, %d expected", resp.ContentLength, size-offset)
	}
	if offset > 0 {
		want := fmt.Sprintf("bytes %d-%d/%d", offset, size-1, size)
		if got := resp.Header.Get("Content-Range"); got != want {
			return refused("range %q offered, %q expected", got, want)
		}
	}
	etag := resp.Header.Get("ETag")
	if d.etag == "" {
		// Only a strong tag promises the same bytes.
		if len(etag) < 2 || etag[0] != '"' {
			return refused("no strong ETag to continue an interrupted download with")
		}
		d.etag = etag
	} else if etag != d.etag {
		return refused("the file changed during the download")
	}
	return nil
}

func (d *partsDownload) disconnect() {
	if d.body != nil {
		// Cancel first: closing would otherwise read on to reuse the connection.
		d.stop()
		_ = d.body.Close()
		d.body = nil
	}
}

func (d *partsDownload) Close() error {
	d.disconnect()
	if d.err == nil {
		d.err = errors.New("read of a closed download")
	}
	return nil
}

// checkStoredParts checks the server's description of an object stored in parts.
func checkStoredParts(args *common.CommandArgs) error {
	object := args.Multipart
	if args.Type != "url" {
		return fmt.Errorf("a file stored in parts cannot have the type %q", args.Type)
	}
	if object.DeclaredSize <= 0 || object.PartSize <= 0 ||
		!partsSHA256Pattern.MatchString(object.PartsSHA256) ||
		!strings.HasSuffix(object.PartsSHA256, fmt.Sprintf("-%d", partCount(object.DeclaredSize, object.PartSize))) {
		return errors.New("the server sent an unusable description of a file stored in parts")
	}
	if limit := config.GlobalSettings.MaxDownloadBytes; limit > 0 && object.DeclaredSize > limit {
		return fmt.Errorf("download too large: %d bytes (max %d)", object.DeclaredSize, limit)
	}
	return nil
}
