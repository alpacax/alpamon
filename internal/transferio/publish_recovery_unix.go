//go:build !windows

package transferio

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	WriteWorkerCleanup = "cleanup-copy"
	copyIdentityPrefix = "copy-identity "
	copyPublished      = "copy-published\n"
)

type fileIdentity struct{ dev, ino uint64 }

func statIdentity(info unix.Stat_t) fileIdentity {
	return fileIdentity{dev: uint64(info.Dev), ino: uint64(info.Ino)}
}

func reportCopyIdentity(status io.Writer, parent, destination fileIdentity) error {
	_, err := fmt.Fprintf(status, "%s%x:%x:%x:%x\n", copyIdentityPrefix, parent.dev, parent.ino, destination.dev, destination.ino)
	return err
}

// WriteWorkerStatus extracts the recovery record from the worker's diagnostics.
func WriteWorkerStatus(status string) (identity, message string) {
	first, rest, _ := strings.Cut(status, "\n")
	if identity, ok := strings.CutPrefix(first, copyIdentityPrefix); ok {
		if diagnostics, published := strings.CutPrefix(rest, copyPublished); published {
			return "", diagnostics
		}
		return identity, rest
	}
	return "", status
}

// RunWriteCleanup recovers from a worker killed after it created the copy
// destination. Run it with the same credentials as the original worker.
func RunWriteCleanup(path, record string, status io.Writer) int {
	if err := recoverCopiedDestination(path, record); err != nil {
		_, _ = fmt.Fprintln(status, err)
		return 1
	}
	return 0
}

func recoverCopiedDestination(path, record string) error {
	parts := strings.Split(record, ":")
	if !filepath.IsAbs(path) || len(parts) != 4 {
		return errors.New("invalid copy recovery record")
	}
	var ids [4]uint64
	for i, part := range parts {
		id, err := strconv.ParseUint(part, 16, 64)
		if err != nil {
			return err
		}
		ids[i] = id
	}
	parent := filepath.Dir(path)
	dir, err := OpenDirectoryForLookup(parent, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: parent, Err: err}
	}
	defer func() { _ = unix.Close(dir) }()
	var current unix.Stat_t
	if err := unix.Fstat(dir, &current); err != nil {
		return &os.PathError{Op: "stat", Path: parent, Err: err}
	}
	if statIdentity(current) != (fileIdentity{dev: ids[0], ino: ids[1]}) {
		return fmt.Errorf("destination directory changed during publication: %s", parent)
	}
	return unlinkCreatedDestination(dir, filepath.Base(path), path, fileIdentity{dev: ids[2], ino: ids[3]})
}
