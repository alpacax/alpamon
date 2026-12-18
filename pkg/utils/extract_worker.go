package utils

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// The extract worker exists for the same reason as the archive worker:
// allow_unzip extraction ran in-process, so alpamon created every extracted
// file and directory as root. Running it as the requesting user gives those
// files the right owner and stops the extraction from writing over paths the
// user could not have touched.
//
// The worker also opens the source and removes it afterwards, so the agent
// never resolves a path the requesting user controls. O_NOFOLLOW refuses a
// symlink at the final component, but the directories above it are still
// dereferenced by whoever opens, and the user can swap those. Doing the open
// here means such a swap resolves against the user's own credentials and buys
// nothing. The same argument covers the unlink, which traverses those
// directories too.

// RunExtractWorker extracts the archive at srcPath into destDir, writing any
// failure to status, and returns the process exit code. A source that is not a
// readable archive is not a failure: nothing is extracted, the source is left
// alone, and the download stands.
// Progress counts bytes read or written. A zero count marks a file boundary.
func RunExtractWorker(ctx context.Context, srcPath, destDir string, status io.Writer, progress func(int)) int {
	return RunExtractWorkerWithOverwrite(ctx, srcPath, destDir, status, progress, false)
}

// RunExtractWorkerWithOverwrite applies the transfer's overwrite choice to each ZIP entry.
func RunExtractWorkerWithOverwrite(ctx context.Context, srcPath, destDir string, status io.Writer, progress func(int), overwrite bool) int {
	var err error
	if ctx.Err() == nil {
		src, reader, info, openErr := openIfZip(ctx, srcPath, filepath.Ext(srcPath), progress, maxTransferZipEntries)
		if src != nil {
			policy := &transferExtraction{source: info, remaining: maxTransferZipBytes, overwrite: overwrite}
			err = policy.extract(ctx, reader, destDir, progress)
			// Close before unlinking. Windows opens without FILE_SHARE_DELETE.
			_ = src.Close()
		} else if openErr != nil {
			err = openErr
		} else if ctx.Err() == nil {
			return 0
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		// An OS error embeds the raw path where the %q around it never
		// reaches, so the escape lands on the whole text.
		_, _ = fmt.Fprintln(status, EscapeControlBytes(err.Error()))
		return 1
	}

	// The archive has been unpacked, so the copy of it is redundant. A failed
	// unlink does not undo the extraction, so it does not fail the download.
	_ = os.Remove(srcPath)
	return 0
}
