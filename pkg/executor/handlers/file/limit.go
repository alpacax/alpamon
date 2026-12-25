package file

import (
	"context"
	"path/filepath"
	"sync"
	"time"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/utils"
)

const (
	// slowestTransfer is the average speed in bytes a second below which a
	// transfer in parts runs out of time.
	slowestTransfer = 5 << 20
	// extractionTime is what an uploaded folder gets to be unpacked in.
	extractionTime = time.Hour
	// maxLimitedSize keeps a nonsensical size from overflowing the limit.
	maxLimitedSize = 1 << 50
)

// mayUseParts reports whether the server allowed parts for any file of a transfer.
func mayUseParts(cmd string, args *common.CommandArgs) bool {
	switch cmd {
	case common.Upload.String():
		return args.InParts
	case common.Download.String():
		if len(args.Files) == 0 {
			return args.InParts
		}
		for _, file := range args.Files {
			if file.InParts {
				return true
			}
		}
	}
	return false
}

// commandLimit is how long a transfer that may use parts gets. An upload starts
// with the fixed limit, which also covers building an archive, and gets its own
// once the size is known.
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
	seconds := (min(size, maxLimitedSize) + slowestTransfer - 1) / slowestTransfer
	return max(common.FileTimeout, time.Duration(seconds)*time.Second)
}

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

func withTransferLimit(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	now := time.Now()
	l := &transferLimit{start: now, end: now.Add(limit)}
	l.mu.Lock()
	defer l.mu.Unlock()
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
