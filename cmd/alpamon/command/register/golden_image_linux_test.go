package register

import (
	"github.com/alpacax/alpamon/v2/pkg/authstate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestUnregisterThenRegisterGoldenImage(t *testing.T) {
	var deleted []string
	cfg := withRecoveryTestEnv(t, mockRegisterServer("new-id", &deleted))
	writeConf(t, cfg, serverURL, "old-id", "old-key")
	root, err := os.MkdirTemp("", "alp-image-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	marker := filepath.Join(root, "var/lib/alpamon/auth-initialized")
	socket := filepath.Join(root, "run/alpamon/auth.sock")
	for _, p := range []string{marker, socket} {
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0750))
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: socket})
	require.NoError(t, err)
	ln.SetUnlinkOnClose(false)
	t.Cleanup(func() { _ = ln.Close() })
	require.NoError(t, os.WriteFile(marker, nil, 0600))
	stopped := false
	stopServiceFn = func() error { stopped = true; return ln.Close() }
	clearAuthStateFn = func() error { require.True(t, stopped); return authstate.ClearUnder(root) }
	require.NoError(t, runUnregister(testCmd(), nil))
	for _, p := range []string{marker, socket} {
		_, err := os.Lstat(p)
		require.ErrorIs(t, err, os.ErrNotExist, p)
	}
	startServiceFn = func() error { return os.WriteFile(marker, nil, 0600) }
	require.NoError(t, runRegister(testCmd(), nil))
	assert.FileExists(t, marker)
}
