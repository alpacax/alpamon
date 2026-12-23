package migrate

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestAProtectedServerDoesNotMigrate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("migrate needs systemd")
	}
	path := filepath.Join(t.TempDir(), "alpamon.db")
	previous, previousURL := identityPathFn, newURL
	t.Cleanup(func() { identityPathFn, newURL = previous, previousURL })
	identityPathFn = func() (string, error) { return path, nil }
	newURL = "https://b.example.com"
	server := &config.ServerConfig{URL: "https://a.example.com", ID: uuid.NewString(), Key: "k"}
	require.NoError(t, refuseProtected(t.Context(), server), "a host without a database")
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("broken", 500)), 0o600))
	require.NoError(t, refuseProtected(t.Context(), server), "a broken database without a key")
	require.NoError(t, os.Remove(path))

	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }() // the agent runs
	attempt, err := store.NewRegistration(t.Context())
	require.NoError(t, err)
	attempt, err = store.SealRegistration(t.Context(), attempt.ID, identity.Registration{
		Name: "test", Platform: "debian", Fingerprint: identity.Fingerprint{Version: 1, Platform: "linux"},
	})
	require.NoError(t, err)
	require.NoError(t, refuseProtected(t.Context(), server))
	require.NoError(t, store.BindRegistration(t.Context(), attempt.ID, uuid.NewString(), server.ID, true))
	require.ErrorContains(t, refuseProtected(t.Context(), server), "alpamon register --force --url https://b.example.com")
}
