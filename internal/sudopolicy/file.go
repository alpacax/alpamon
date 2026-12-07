// Package sudopolicy stores the workspace's local sudo restriction.
package sudopolicy

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
)

const RetryFilename = "local-sudo-writer-retry"

// RetryPath keeps revocation state outside the agent runtime directory.
func RetryPath(runDir string) string {
	return filepath.Join(runDir+"-policy", RetryFilename)
}

const Filename = "local-sudo-blocked"

func syncDir(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

func Clear(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	err := syncDir(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func Store(path, workspace string, owner int) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".local-sudo-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	digest := sha256.Sum256([]byte(workspace))
	if err = f.Chown(owner, -1); err == nil {
		_, err = f.Write(digest[:])
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(path)
}

func Load(path, workspace string) (bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	defer func() { _ = f.Close() }()
	var stored [sha256.Size]byte
	if _, err = io.ReadFull(f, stored[:]); err != nil {
		return true, err
	}
	if workspace == "" || stored == sha256.Sum256([]byte(workspace)) {
		return true, nil
	}
	err = Clear(path)
	return err != nil, err
}
