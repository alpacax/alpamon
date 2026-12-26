package file

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/utils"
)

const (
	// slowestTransfer is the average speed in bytes a second below which a
	// transfer in parts that needs more than common.FileTimeout runs out of time.
	slowestTransfer = 5 << 20
	// extractionTime is what an uploaded folder gets to be unpacked in.
	extractionTime = time.Hour
	// maxLimitedSize keeps a nonsensical size from overflowing the limit.
	maxLimitedSize = 1 << 50
)

// transferLimit is a deadline that can move.
type transferLimit struct {
	mu    sync.Mutex
	start time.Time
	end   time.Time
	timer *time.Timer
}

type transferLimitKey struct{}

// transferLimitError is the cause of a context whose transferLimit ran out.
type transferLimitError struct{ elapsed time.Duration }

func (e transferLimitError) Error() string {
	_, banner, _ := common.TimeoutError(e.elapsed)
	return banner
}

// commandLimit is how long a transfer that may use parts gets. An upload starts
// with the fixed limit, which also covers building an archive, and gets a new
// one once it is sent in parts.
func commandLimit(cmd string, args *common.CommandArgs) time.Duration {
	if cmd == common.Upload.String() {
		return common.FileTimeout
	}
	var size int64
	var unzip bool
	add := func(file common.Multipart, allowUnzip bool) {
		if file.InParts {
			size = min(size+min(max(file.DeclaredSize, 0), maxLimitedSize), maxLimitedSize)
			unzip = unzip || allowUnzip
		}
	}
	if len(args.Files) == 0 {
		add(args.Multipart, args.AllowUnzip)
	}
	for _, file := range args.Files {
		add(file.Multipart, file.AllowUnzip)
	}
	limit := sizeLimit(size)
	if unzip {
		limit += extractionTime
	}
	return limit
}

// sizeLimit is how long moving size bytes in parts may take.
func sizeLimit(size int64) time.Duration {
	seconds := (size + slowestTransfer - 1) / slowestTransfer
	return max(common.FileTimeout, time.Duration(seconds)*time.Second)
}

func withTransferLimit(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	now := time.Now()
	l := &transferLimit{start: now, end: now.Add(limit)}
	l.timer = time.AfterFunc(limit, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		// restart may have moved the end while this was already on its way.
		if !time.Now().Before(l.end) {
			cancel(transferLimitError{l.end.Sub(l.start)})
		}
	})
	return context.WithValue(ctx, transferLimitKey{}, l), func() {
		l.timer.Stop()
		cancel(nil)
	}
}

// restartTransferLimit gives a transfer in parts limit from now on.
func restartTransferLimit(ctx context.Context, limit time.Duration) {
	if l, ok := ctx.Value(transferLimitKey{}).(*transferLimit); ok {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.end = time.Now().Add(limit)
		l.timer.Reset(limit)
	}
}

// partsThreshold is the size from which a file is sent in parts.
func partsThreshold(args *common.CommandArgs) int64 {
	if args.MultipartThreshold > 0 {
		return args.MultipartThreshold
	}
	return defaultPartsThreshold
}

// archiveSpaceCheck is the source size from which building an archive needs a
// free space check first, or zero for never.
func archiveSpaceCheck(args *common.CommandArgs) int64 {
	if !args.InParts {
		return 0
	}
	return partsThreshold(args)
}

// finished reports whether code is the final word on a command that may use
// parts: its report already says the file arrived, so a limit that ran out
// since changes nothing.
func finished(ctx context.Context, code int) bool {
	return code == 0 && ctx.Value(transferLimitKey{}) != nil
}

// timeoutMessage puts message after banner when it tells what became of the
// file that was there before.
func timeoutMessage(banner, message string) string {
	if strings.Contains(message, transferio.DamageWarning) {
		return banner + ": " + message
	}
	return banner
}

func newArchiveSpace(destPath string, from int64) (*utils.ArchiveSpace, error) {
	if from <= 0 {
		return nil, nil
	}
	free, err := transferio.AvailableSpace(filepath.Dir(destPath))
	if err != nil {
		return nil, err
	}
	return &utils.ArchiveSpace{From: from, Free: free}, nil
}
