package utils

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var (
	systemdAvailable bool
	systemdOnce      sync.Once
)

// HasSystemd returns true if systemd is available and running as PID 1.
func HasSystemd() bool {
	systemdOnce.Do(func() {
		systemdAvailable = detectSystemd(os.DirFS("/"))
	})
	return systemdAvailable
}

func detectSystemd(root fs.FS) bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	return systemdPID1(root)
}

// SystemdBooted checks for a local system manager independently of systemctl.
func SystemdBooted(root fs.FS) bool {
	if !systemdPID1(root) {
		return false
	}
	// A container can see the host's PID 1. Check the local runtime
	// directory as sd_booted does.
	info, err := fs.Stat(root, "run/systemd/system")
	return err == nil && info.IsDir()
}

func systemdPID1(root fs.FS) bool {
	// Only Linux uses /proc/1/comm to verify PID 1 is systemd.
	// Other platforms (macOS, etc.) always return false even if
	// systemctl happens to be in PATH (e.g., via Homebrew).
	if runtime.GOOS != "linux" {
		return false
	}
	data, err := fs.ReadFile(root, "proc/1/comm")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == "systemd"
}

type alpamonDir struct {
	Path string
	Mode os.FileMode
}

// getAlpamonDirs returns required directories for alpamon.
// On Linux, these match configs/tmpfile.conf and scripts/postinstall.sh:create_directories().
// RunDir() varies by platform and privilege: /run/alpamon (Linux root),
// /var/run/alpamon (macOS root), or /tmp/alpamon (non-root on any platform).
func getAlpamonDirs() []alpamonDir {
	return []alpamonDir{
		{ConfigDir(), 0700},
		{DataDir(), 0750},
		{LogDir(), 0750},
		{RunDir(), 0750},
	}
}

// EnsureDirectories creates required alpamon directories with permissions
// and root:root ownership matching configs/tmpfile.conf.
// Replaces systemd-tmpfiles when systemd is unavailable.
func EnsureDirectories() error {
	return ensurePlatformDirectories(true)
}

func ensureDirectoriesWithRoot(root string) error {
	for _, d := range getAlpamonDirs() {
		path := d.Path
		if root != "" {
			// Convert absolute path to relative for test root overlay.
			// On Unix: strip leading "/" (e.g., /etc/alpamon → etc/alpamon)
			// On Windows: strip volume + separator (e.g., C:\ProgramData → ProgramData)
			rel := path
			if vol := filepath.VolumeName(rel); vol != "" {
				rel = rel[len(vol):]
			}
			rel = strings.TrimPrefix(rel, string(os.PathSeparator))
			path = filepath.Join(root, rel)
		}
		if err := os.MkdirAll(path, d.Mode); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", path, err)
		}
		if err := os.Chmod(path, d.Mode); err != nil {
			return fmt.Errorf("failed to set permissions on %s: %w", path, err)
		}
		// Enforce root:root ownership to match tmpfile.conf.
		// Skip in tests (non-empty root) and on Windows (no Unix ownership).
		if root == "" && runtime.GOOS != "windows" {
			if err := os.Chown(path, 0, 0); err != nil {
				return fmt.Errorf("failed to set ownership on %s: %w", path, err)
			}
		}
	}
	return nil
}
