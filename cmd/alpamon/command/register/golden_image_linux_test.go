package register

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/authstate"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	var stop func()
	startServiceFn = func() error {
		am := runner.NewEmptyAuthManager()
		done := make(chan error, 1)
		go func() {
			done <- am.StartAuthListener(context.Background(), socket, filepath.Dir(marker), uint32(os.Geteuid()), uint32(os.Getegid()))
		}()
		stop = sync.OnceFunc(func() { am.Stop(); assert.NoError(t, <-done) })
		t.Cleanup(stop)
		select {
		case <-am.AuthReady():
			return nil
		case <-time.After(3 * time.Second):
			return fmt.Errorf("listener startup timed out")
		}
	}
	require.NoError(t, startServiceFn())
	require.FileExists(t, marker)
	stopServiceFn = func() (func() error, error) { stop(); return nil, nil }
	clearAuthStateFn = func() error { return authstate.ClearUnder(root) }
	require.NoError(t, runUnregister(testCmd(), nil))
	for _, p := range []string{marker, socket} {
		_, err := os.Lstat(p)
		require.ErrorIs(t, err, os.ErrNotExist, p)
	}
	require.NoError(t, runRegister(testCmd(), nil))
	conn, err := net.Dial("unix", socket)
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	assert.FileExists(t, marker)
}
