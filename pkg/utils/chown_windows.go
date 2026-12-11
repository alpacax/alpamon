//go:build windows

package utils

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
)

// ChownRecursive is unsupported on Windows, which has no uid/gid ownership.
func ChownRecursive(_ context.Context, path string, uid, gid, linkOwner int) (skipped int, err error) {
	if path == "" {
		return 0, errors.New("path must not be empty")
	}
	return 0, fmt.Errorf("chown %s: %w", filepath.Clean(path), errors.ErrUnsupported)
}

// ChownDirRecursive is unsupported on Windows, which has no uid/gid ownership.
func ChownDirRecursive(ctx context.Context, path string, uid, gid, linkOwner int) (skipped int, err error) {
	return ChownRecursive(ctx, path, uid, gid, linkOwner)
}
