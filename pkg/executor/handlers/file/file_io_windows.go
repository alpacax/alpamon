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
// reads src and leaves an existing file alone until src has ended well, unless
// no file can be created beside it. A size of zero makes neither promise.
//
// Everything after the first open goes through handles: the agent is SYSTEM,
// and someone else may be able to swap a directory on the way to a name.
func writeSizedFileAs(ctx context.Context, path string, src io.Reader, sysProcAttr *syscall.SysProcAttr, allowOverwrite bool, size int64) error {
	if size == 0 {
		return writeFileAs(ctx, path, src, sysProcAttr, allowOverwrite)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return writeNewFile(ctx, path, src, size)
	} else if err != nil {
		return err
	}
	if !allowOverwrite {
		return os.ErrExist
	}
	return replaceFile(ctx, path, src, size)
}

// writeNewFile receives src in a file that nobody else can open and that
// Windows deletes when its handle closes, also when the agent is killed. Only
// complete content takes that mark off.
func writeNewFile(ctx context.Context, path string, src io.Reader, size int64) error {
	// Without a descriptor the file gets the access control list of its directory.
	file, err := createExclusive(path, nil, windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if err := setDeleteOnClose(file, true); err != nil {
		return err
	}
	if err := transferio.CheckFileSpace(file, size); err != nil {
		return err
	}
	if err := copyTransfer(ctx, file, src); err != nil {
		return err
	}
	if err := transferio.SyncWithProgress(file.Sync, transferProgress(ctx)); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := setDeleteOnClose(file, false); err != nil {
		return err
	}
	return file.Close()
}

// replaceFile receives src beside an existing file and then writes it over that
// file, which so keeps its access control list and links.
func replaceFile(ctx context.Context, path string, src io.Reader, size int64) error {
	// Prove the right to write the file before receiving anything. It is not
	// kept open, which would keep other programs from using it meanwhile.
	target, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = target.Close() }()
	before, err := target.Stat()
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	staged, err := createPrivate(filepath.Join(filepath.Dir(path), temporaryWriteName(filepath.Base(path))))
	if os.IsPermission(err) {
		if err := transferio.CheckReplaceSpace(target, size); err != nil {
			return err
		}
		return writeInPlace(ctx, target, src)
	}
	if err != nil {
		return err
	}
	defer func() { _ = staged.Close() }()
	if err := errors.Join(transferio.CheckStagedReplaceSpace(target, staged, size), target.Close()); err != nil {
		return err
	}
	if err := copyTransfer(ctx, staged, src); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return replaceContent(ctx, path, before, staged)
}

// writeInPlace gives an open file the content of src as it arrives. The file
// stays when src fails, because removing it would go by its name.
func writeInPlace(ctx context.Context, file *os.File, src io.Reader) error {
	if err := file.Truncate(0); err != nil {
		return err
	}
	err := copyTransfer(ctx, file, src)
	if err == nil {
		err = transferio.SyncWithProgress(file.Sync, transferProgress(ctx))
	}
	if err = errors.Join(err, ctx.Err(), file.Close()); err != nil {
		return fmt.Errorf(transferio.DamageWarning+": %w", err)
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
	return createExclusive(path, descriptor, windows.FILE_FLAG_DELETE_ON_CLOSE)
}

func createExclusive(path string, descriptor *windows.SECURITY_DESCRIPTOR, flags uint32) (*os.File, error) {
	extended := path
	if len(path) >= 248 && filepath.VolumeName(path) != "" && !strings.HasPrefix(path, `\\`) {
		// The os package does the same for the long names it opens.
		extended = `\\?\` + filepath.Clean(path)
	}
	name, err := windows.UTF16PtrFromString(extended)
	if err != nil {
		return nil, err
	}
	var attributes *windows.SecurityAttributes
	if descriptor != nil {
		attributes = &windows.SecurityAttributes{SecurityDescriptor: descriptor}
		attributes.Length = uint32(unsafe.Sizeof(*attributes))
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, 0, attributes,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}

// setDeleteOnClose marks an open file for deletion or takes the mark off again,
// which FILE_FLAG_DELETE_ON_CLOSE does not allow.
func setDeleteOnClose(file *os.File, remove bool) error {
	var disposition byte // FILE_DISPOSITION_INFO
	if remove {
		disposition = 1
	}
	if err := windows.SetFileInformationByHandle(windows.Handle(file.Fd()), windows.FileDispositionInfo, &disposition, 1); err != nil {
		return &os.PathError{Op: "set disposition", Path: file.Name(), Err: err}
	}
	return nil
}

// replaceContent runs to the end once started: from its first write on, the
// old content is gone and stopping would leave neither file. before is the file
// that path led to when its space was checked.
func replaceContent(ctx context.Context, path string, before os.FileInfo, staged *os.File) error {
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
	if !os.SameFile(before, info) {
		return fmt.Errorf("%s became another file during the download", path)
	}
	if err := transferio.CheckReplaceSpace(file, size); err != nil {
		return err
	}
	// Resize before anything is written over: growing takes the space, and
	// Windows refuses to shrink a file that a program has mapped.
	if err := file.Truncate(size); err != nil {
		return errors.Join(fmt.Errorf("resize %s: %w", path, err), file.Truncate(info.Size()))
	}
	_, err = io.Copy(transferio.Writer(context.WithoutCancel(ctx), file, transferProgress(ctx)), staged)
	if err == nil {
		err = transferio.SyncWithProgress(file.Sync, transferProgress(ctx))
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return fmt.Errorf(transferio.DamageWarning+": %w", err)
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
