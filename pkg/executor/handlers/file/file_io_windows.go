package file

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"golang.org/x/sys/windows"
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

// fileSizeAs returns the size of a file.
func fileSizeAs(_ context.Context, path string, _ *syscall.SysProcAttr) (int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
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

// writeSizedFileAs is writeFileAs for a src of a known size that ends without
// an error only when its content is right. It checks the free space before it
// reads src and leaves an existing file alone until src has ended well.
//
// The content arrives in a file beside the destination. A new file is renamed
// into place. An existing one is written over, so it keeps its access control
// list.
func writeSizedFileAs(ctx context.Context, path string, src io.Reader, sysProcAttr *syscall.SysProcAttr, allowOverwrite bool, size int64) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	replacing := false
	var existing int64
	if _, err := os.Lstat(path); err == nil {
		if !allowOverwrite {
			return os.ErrExist
		}
		replacing = true
		// Prove the right to write the file before receiving anything.
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		existing = info.Size()
	} else if !os.IsNotExist(err) {
		return err
	}

	temporary := filepath.Join(parent, temporaryWriteName(filepath.Base(path)))
	var staged *os.File
	var err error
	if replacing {
		staged, err = createPrivate(temporary)
	} else {
		// The rename keeps the access control list a new file gets here.
		staged, err = os.OpenFile(temporary, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0644)
	}
	if replacing && os.IsPermission(err) {
		// Someone who may write the file but not create one next to it still
		// gets it written in place, without the protection above.
		if err := transferio.CheckSpace(parent, size-existing); err != nil {
			return err
		}
		return writeFileAs(ctx, path, src, sysProcAttr, allowOverwrite)
	}
	if err != nil {
		return err
	}
	// Without a rename these remove the file; after one they are no-ops.
	defer func() { _ = os.Remove(temporary) }()
	defer func() { _ = staged.Close() }()
	needed := size
	if replacing {
		// The received copy is still there while the file is written over.
		growth := max(0, size-existing)
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		if strings.EqualFold(filepath.VolumeName(target), filepath.VolumeName(path)) {
			needed += growth
		} else if err := transferio.CheckSpace(filepath.Dir(target), growth); err != nil {
			return err
		}
	}
	if err := transferio.CheckSpace(parent, needed); err != nil {
		return err
	}
	if err := copyTransfer(ctx, staged, src); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if replacing {
		return replaceContent(ctx, path, staged)
	}
	if err := staged.Close(); err != nil {
		return err
	}
	from, err := windows.UTF16PtrFromString(temporary)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	// Without MOVEFILE_REPLACE_EXISTING the rename fails when a file appeared
	// at path in the meantime.
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return &os.LinkError{Op: "rename", Old: temporary, New: path, Err: err}
	}
	return nil
}

// createPrivate creates a file that only administrators, SYSTEM and its owner
// may open, and nobody while it is open here. The directory's access control
// list may let more people read or change it than the file it will replace, and
// its content is not checked again. Windows deletes it when the handle closes,
// also when the agent is killed.
func createPrivate(path string) (*os.File, error) {
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)")
	if err != nil {
		return nil, err
	}
	attributes := &windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attributes.Length = uint32(unsafe.Sizeof(*attributes))
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, 0, attributes,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}

// replaceContent runs to the end once started: from its first write on, the
// old content is gone and stopping would leave neither file.
func replaceContent(ctx context.Context, path string, staged *os.File) error {
	size, err := staged.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if _, err := staged.Seek(0, io.SeekStart); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if err := transferio.CheckSpace(filepath.Dir(path), size-info.Size()); err != nil {
		return err
	}
	_, err = io.Copy(transferio.Writer(context.WithoutCancel(ctx), file, transferProgress(ctx)), staged)
	if err == nil {
		err = file.Truncate(size)
	}
	if err == nil {
		err = transferio.SyncWithProgress(file.Sync, transferProgress(ctx))
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return fmt.Errorf("the existing file may be damaged: %w", err)
	}
	return nil
}

func validateTransferDestination(string, *syscall.SysProcAttr) error { return nil }

func fileIsDirAs(_ context.Context, path string, _ *syscall.SysProcAttr) (bool, error) {
	info, err := os.Stat(path)
	return err == nil && info.IsDir(), err
}
func fileExistsAs(_ context.Context, path string, _ *syscall.SysProcAttr) (bool, error) {
	return utils.FileExists(path), nil
}
