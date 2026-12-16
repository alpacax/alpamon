package utils

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/alpacax/alpamon/v2/internal/transferio"
)

// nonZipExt contains file extensions that are zip-like but shouldn't be auto-unzipped
var nonZipExt = map[string]bool{
	".jar":   true,
	".war":   true,
	".ear":   true,
	".apk":   true,
	".xpi":   true,
	".vsix":  true,
	".crx":   true,
	".egg":   true,
	".whl":   true,
	".appx":  true,
	".msix":  true,
	".ipk":   true,
	".nupkg": true,
	".kmz":   true,
}

func CopyFile(src, dst string, allowOverwrite bool) error {
	if src == "" {
		return fmt.Errorf("source path must not be empty")
	}
	if dst == "" {
		return fmt.Errorf("destination path must not be empty")
	}
	src = filepath.Clean(src)
	dst = filepath.Clean(dst)
	srcFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = srcFile.Close() }()

	dstFile, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer func() { _ = dstFile.Close() }()

	_, err = io.Copy(dstFile, srcFile)
	if err != nil {
		return err
	}

	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}

	err = os.Chmod(dst, srcInfo.Mode())
	if err != nil {
		return err
	}

	return nil
}

func CopyDir(src, dst string, allowOverwrite bool) error {
	if src == "" {
		return fmt.Errorf("source path must not be empty")
	}
	if dst == "" {
		return fmt.Errorf("destination path must not be empty")
	}
	src = filepath.Clean(src)
	dst = filepath.Clean(dst)
	rel, err := filepath.Rel(src, dst)
	if err != nil {
		return err
	}

	if rel != "." && !strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%s is inside %s, causing infinite recursion", dst, src)
	}

	// Check if dst already exists and allowOverwrite is true
	var backupPath string
	if _, err := os.Stat(dst); err == nil && allowOverwrite {
		// Create backup by renaming existing dst
		backupPath = generateBackupPath(dst)
		if err := os.Rename(dst, backupPath); err != nil {
			return fmt.Errorf("failed to backup existing directory: %w", err)
		}
	}

	// Perform the actual copy
	err = copyDirRecursive(src, dst)
	if err != nil {
		// Rollback: restore backup if exists
		if backupPath != "" {
			_ = os.RemoveAll(dst)
			_ = os.Rename(backupPath, dst)
		}
		return err
	}

	// Success: remove backup if exists
	if backupPath != "" {
		_ = os.RemoveAll(backupPath)
	}

	return nil
}

func generateBackupPath(path string) string {
	for i := 1; ; i++ {
		candidate := fmt.Sprintf("%s_backup_%d", path, i)
		if _, err := os.Stat(candidate); os.IsNotExist(err) {
			return candidate
		}
	}
}

func copyDirRecursive(src, dst string) error {
	src = filepath.Clean(src)
	dst = filepath.Clean(dst)
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}

	err = os.MkdirAll(dst, srcInfo.Mode())
	if err != nil {
		return err
	}

	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		srcPath := filepath.Join(src, entry.Name())
		dstPath := filepath.Join(dst, entry.Name())

		if entry.IsDir() {
			err = copyDirRecursive(srcPath, dstPath)
			if err != nil {
				return err
			}
		} else {
			err = CopyFile(srcPath, dstPath, true)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func FormatPermissions(mode os.FileMode) string {
	permissions := []byte{'-', '-', '-', '-', '-', '-', '-', '-', '-', '-'}

	if mode.IsDir() {
		permissions[0] = 'd'
	}

	rwxBits := []os.FileMode{0400, 0200, 0100, 0040, 0020, 0010, 0004, 0002, 0001}
	rwxChars := []byte{'r', 'w', 'x'}

	for i, bit := range rwxBits {
		if mode&bit != 0 {
			permissions[i+1] = rwxChars[i%3]
		}
	}

	specialBits := []struct {
		mask     os.FileMode
		position int
		execPos  int
		char     byte
	}{
		{os.ModeSetuid, 3, 3, 's'},
		{os.ModeSetgid, 6, 6, 's'},
		{os.ModeSticky, 9, 9, 't'},
	}

	for _, sp := range specialBits {
		if mode&sp.mask != 0 {
			if permissions[sp.execPos] == 'x' {
				permissions[sp.position] = sp.char
			} else {
				permissions[sp.position] = sp.char - ('x' - 'X')
			}
		}
	}

	return string(permissions)
}

// GetFileInfo is implemented in fs_unix.go and fs_windows.go

func GetCopyPath(src, dst string) string {
	src = filepath.Clean(src)
	dst = filepath.Clean(dst)
	base := filepath.Base(src)
	ext := filepath.Ext(base)
	name := strings.TrimSuffix(base, ext)
	parent := filepath.Dir(dst)

	for i := 1; ; i++ {
		candidate := filepath.Join(parent, fmt.Sprintf("%s (%d)%s", name, i, ext))
		_, err := os.Stat(candidate)
		if os.IsNotExist(err) {
			return candidate
		}
	}
}

func FileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(filepath.Clean(path))
	return !os.IsNotExist(err)
}

// OpenIfZip returns the open file if path is a valid zip and ext is not in the
// denylist, else nil. Caller must Close. Returning the file rather than a zip
// reader means the handle that was validated is the handle that gets read, so
// the archive cannot change between the check and the extraction.
//
// The open uses O_NOFOLLOW. On the extract path this runs inside the demoted
// worker, so a symlink raced in at this path resolves against the requesting
// user either way; refusing it keeps the worker from being steered at a target
// the user reached some other way, and the file is then treated as not a zip,
// so nothing is extracted.
func OpenIfZip(path, ext string) *os.File {
	f, _, _, _ := openIfZip(context.Background(), path, ext, nil, 0)
	return f
}

// Only transfers set an entry limit. A refusal must reach the worker as an
// error so it cannot report the archive as an ordinary successful download.
func openIfZip(ctx context.Context, path, ext string, progress func(int), entryLimit uint64) (*os.File, *zip.Reader, os.FileInfo, error) {
	if _, found := nonZipExt[strings.ToLower(ext)]; found {
		return nil, nil, nil, nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, nil, nil, nil
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, nil, nil
	}
	input := transferio.ReaderAt(ctx, f, progress)
	if entryLimit > 0 && zipEntriesExceed(input, info.Size(), entryLimit) {
		_ = f.Close()
		return nil, nil, nil, fmt.Errorf("ZIP exceeds the limit of %d entries", entryLimit)
	}
	reader, err := zip.NewReader(input, info.Size())
	if err != nil {
		_ = f.Close()
		return nil, nil, nil, nil
	}
	return f, reader, info, nil
}
