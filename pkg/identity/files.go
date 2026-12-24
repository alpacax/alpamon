package identity

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/alpacax/alpamon/v2/internal/filemark"
	"github.com/alpacax/alpamon/v2/pkg/utils"
)

const materialDirName = "identity"

var errProtectedOwnerMismatch = errors.New("identity directory or file is owned by a different account than the one running Alpamon")

func openProtectedFiles(root string) (*os.Root, error) {
	path := filepath.Join(root, materialDirName)
	if err := createProtectedDir(path); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("create protected identity directory: %w", err)
	}
	files, err := openExistingFiles(root)
	if err != nil {
		return nil, err
	}
	if err := utils.SyncDirectory(root); err != nil {
		return nil, errors.Join(err, files.Close())
	}
	return files, nil
}

func openExistingFiles(root string) (*os.Root, error) {
	path := filepath.Join(root, materialDirName)
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return nil, errCorruptStore
	}
	files, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("open protected identity directory: %w", err)
	}
	dir, err := files.Open(".")
	if err != nil {
		return nil, errors.Join(err, files.Close())
	}
	err = errors.Join(checkProtected(dir, info, true), dir.Close())
	if err != nil {
		return nil, errors.Join(err, files.Close())
	}
	return files, nil
}

func readProtected(root *os.Root, name string, limit int) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > int64(limit) {
		return nil, errCorruptStore
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	if err := checkProtected(file, info, false); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if len(data) > limit {
		err = errCorruptStore
	}
	return data, errors.Join(err, file.Close())
}

// fileMark returns the filemark of a protected file.
func fileMark(root *os.Root, name string) (string, error) {
	file, err := root.Open(name)
	if err != nil {
		return "", err
	}
	mark, err := filemark.Read(file)
	return mark, errors.Join(err, file.Close())
}

func writeProtected(root *os.Root, name string, data []byte) error {
	return writeProtectedFile(root, name, func(file *os.File) error {
		_, err := file.Write(data)
		return err
	})
}

func writeProtectedFile(root *os.Root, name string, write func(*os.File) error) (err error) {
	temp := name + ".tmp"
	file, err := createProtectedFile(root, temp)
	if err != nil {
		return fmt.Errorf("create temporary identity file: %w", err)
	}
	defer func() {
		if err != nil {
			removeErr := root.Remove(temp)
			if !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, removeErr)
			}
		}
	}()
	info, err := file.Stat()
	if err == nil {
		err = checkProtected(file, info, false)
	}
	if err != nil {
		return fmt.Errorf("check temporary identity file: %w", errors.Join(err, file.Close()))
	}
	err = write(file)
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return fmt.Errorf("write protected identity file: %w", err)
	}
	if err := commitProtectedFile(root, temp, name); err != nil {
		return fmt.Errorf("commit protected identity file: %w", err)
	}
	return utils.SyncDirectory(root.Name())
}
