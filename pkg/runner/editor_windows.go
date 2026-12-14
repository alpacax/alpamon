//go:build windows

package runner

import (
	"context"
	"errors"
)

var errUserDataDirUnsupported = errors.New("code-server user data dir is not implemented on Windows")

// Unreachable while editorTunnelSupported rejects Windows (#379). It refuses rather than write
// by path: any user can plant a junction that redirects a LocalSystem write, as a symlink can on Unix.
func setupUserDataFiles(ctx context.Context, homeDir, dirName string, configData, settingsData []byte, owner *userDataOwner) error {
	return errUserDataDirUnsupported
}
