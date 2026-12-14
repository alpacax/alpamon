package file

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/alpacax/alpamon/v2/pkg/utils"
)

// readFileAs reads a file directly on Windows (no privilege demotion available).
func readFileAs(ctx context.Context, path string, sysProcAttr *syscall.SysProcAttr) (io.ReadCloser, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// writeFileAs streams src into a file directly on Windows (no privilege demotion available).
func writeFileAs(ctx context.Context, path string, src io.Reader, sysProcAttr *syscall.SysProcAttr, allowOverwrite bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if allowOverwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0644)
	if err != nil {
		return err
	}
	err = copyTransfer(ctx, f, src)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path) // drop partial write so retry isn't blocked by AllowOverwrite=false
	}
	return err
}

func validateTransferDestination(string, *syscall.SysProcAttr) error { return nil }

func fileIsDirAs(_ context.Context, path string, _ *syscall.SysProcAttr) (bool, error) {
	info, err := os.Stat(path)
	return err == nil && info.IsDir(), err
}
func fileExistsAs(_ context.Context, path string, _ *syscall.SysProcAttr) (bool, error) {
	return utils.FileExists(path), nil
}
