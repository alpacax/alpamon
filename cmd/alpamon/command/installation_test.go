package command

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/pidfile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecondDaemonRefusedAtPIDGateBeforeSockets(t *testing.T) {
	if runtimeDir := os.Getenv("ALPAMON_TEST_DAEMON_RUNTIME"); runtimeDir != "" {
		installation, err := openDaemonInstallation(t.Context(), func(ctx context.Context) (*identity.Store, error) {
			return identity.OpenAt(ctx, filepath.Join(runtimeDir, "second", "alpamon.db"))
		}, filepath.Join(runtimeDir, "alpamon.pid"))
		if err != nil {
			os.Exit(1)
		}
		defer func() { assert.NoError(t, installation.Close()) }()
		for _, socket := range []string{"auth.sock", "logs.sock"} {
			require.NoError(t, os.WriteFile(filepath.Join(runtimeDir, socket), nil, 0o600))
		}
		return
	}

	runtimeDir := t.TempDir()
	_, err := pidfile.WritePID(filepath.Join(runtimeDir, "alpamon.pid"))
	require.NoError(t, err)
	first, err := identity.OpenAt(t.Context(), filepath.Join(runtimeDir, "first.db"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, first.Close()) })
	secondRoot := filepath.Join(runtimeDir, "second")
	require.NoError(t, os.Mkdir(secondRoot, 0o700))
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSecondDaemonRefusedAtPIDGateBeforeSockets$")
	cmd.Env = append(os.Environ(), "ALPAMON_TEST_DAEMON_RUNTIME="+runtimeDir)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "%s", output)
	assert.Equal(t, 1, exit.ExitCode())
	var event map[string]string
	require.NoError(t, json.Unmarshal(output, &event))
	assert.Equal(t, "error", event["level"])
	assert.Equal(t, "Failed to create PID file", event["message"])
	assert.Contains(t, event["error"], "pidfile already exists")
	for _, path := range []string{"auth.sock", "logs.sock", filepath.Join("second", "alpamon-identity.lock")} {
		_, err := os.Lstat(filepath.Join(runtimeDir, path))
		assert.ErrorIs(t, err, os.ErrNotExist, path)
	}
	pid, err := os.ReadFile(filepath.Join(runtimeDir, "alpamon.pid"))
	require.NoError(t, err)
	assert.Equal(t, strconv.Itoa(os.Getpid()), string(pid))
}

func TestSharedInstallationStartsOneDaemon(t *testing.T) {
	if path := os.Getenv("ALPAMON_TEST_SHARED_INSTALLATION"); path != "" {
		installation, err := openDaemonInstallation(t.Context(), func(ctx context.Context) (*identity.Store, error) {
			return identity.OpenAt(ctx, path)
		}, filepath.Join(filepath.Dir(path), "test.pid"))
		if err != nil {
			os.Exit(1)
		}
		require.NoError(t, installation.Close())
		return
	}

	path := filepath.Join(t.TempDir(), "alpamon.db")
	installation, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, installation.Close()) })
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSharedInstallationStartsOneDaemon$")
	cmd.Env = append(os.Environ(), "ALPAMON_TEST_SHARED_INSTALLATION="+path)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	assert.Equal(t, 1, exit.ExitCode())
	var event map[string]string
	require.NoError(t, json.Unmarshal(output, &event))
	assert.Equal(t, "error", event["level"])
	assert.Equal(t, "Alpamon is already running for this installation", event["message"])
	_, err = os.Stat(filepath.Join(filepath.Dir(path), "test.pid"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestCanceledInstallationStartupClearsPIDFile(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pidPath := filepath.Join(t.TempDir(), "alpamon.pid")
	_, err := openDaemonInstallation(ctx, func(ctx context.Context) (*identity.Store, error) {
		cancel()
		return nil, ctx.Err()
	}, pidPath)
	assert.ErrorIs(t, err, context.Canceled)
	_, err = os.Lstat(pidPath)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestRestartReleasesLockBeforeReplacementStarts(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "alpamon.db")
	store, err := identity.OpenAt(ctx, path)
	require.NoError(t, err)
	restarted := false
	finishDaemon(func() bool {
		_, locked := identity.OpenAt(ctx, path)
		assert.ErrorIs(t, locked, identity.ErrAlreadyRunning)
		return false
	}, store, func() {
		restarted = true
		_, journalErr := store.PrepareRegistration(ctx)
		assert.ErrorIs(t, journalErr, identity.ErrStoreClosed)
		replacement, err := identity.OpenAt(ctx, path)
		require.NoError(t, err)
		assert.NoError(t, replacement.Close())
	})
	assert.True(t, restarted)
}

func TestRestartAfterShutdownTimeoutReleasesAfterStoreClose(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "alpamon.db")
	store, err := identity.OpenAt(ctx, path)
	require.NoError(t, err)
	letWorkerWrite := make(chan struct{})
	workerResult := make(chan error, 1)
	go func() {
		<-letWorkerWrite
		_, err := store.PrepareRegistration(ctx)
		workerResult <- err
	}()

	finishDaemon(func() bool {
		_, locked := identity.OpenAt(ctx, path)
		assert.ErrorIs(t, locked, identity.ErrAlreadyRunning)
		return true
	}, store, func() {
		replacement, err := identity.OpenAt(ctx, path)
		require.NoError(t, err)
		defer func() { assert.NoError(t, replacement.Close()) }()
		close(letWorkerWrite)
		assert.ErrorIs(t, <-workerResult, identity.ErrStoreClosed)
		db, err := replacement.Client()
		require.NoError(t, err)
		empty, err := db.IdentityRecord.Query().Count(ctx)
		require.NoError(t, err)
		assert.Zero(t, empty)
	})
}
