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
	previous, previousURL, previousCA := identityPathFn, newURL, caCert
	t.Cleanup(func() { identityPathFn, newURL, caCert = previous, previousURL, previousCA })
	caCert = ""
	identityPathFn = func() (string, error) { return path, nil }
	newURL = "https://b.example.com"
	server := &config.ServerConfig{URL: "https://a.example.com", ID: uuid.NewString(), Key: "k"}
	require.NoError(t, refuseProtected(t.Context(), "alpamon.conf", server), "a host without a database")
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("broken", 500)), 0o600))
	require.NoError(t, refuseProtected(t.Context(), "alpamon.conf", server), "a broken database without a key")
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
	require.NoError(t, refuseProtected(t.Context(), "alpamon.conf", server))
	require.NoError(t, store.BindRegistration(t.Context(), attempt.ID, uuid.NewString(), server.ID, true))
	err = refuseProtected(t.Context(), "alpamon.conf", server)
	require.ErrorContains(t, err, "run over SSH or on the console: alpamon register --force --url https://b.example.com --token <token>")
	caCert = "/etc/ssl/b.pem"
	require.ErrorContains(t, refuseProtected(t.Context(), "alpamon.conf", server), "--url https://b.example.com --ca-cert /etc/ssl/b.pem --token <token>")

	// The stored credential of another server comes first.
	_, err = store.ProposeCandidate(t.Context(), server.ID, uuid.NewString())
	require.NoError(t, err)
	claim := uuid.NewString()
	require.NoError(t, store.SetCase(t.Context(), server.ID, claim))
	_, err = store.PrepareHandoff(t.Context(), claim)
	require.NoError(t, err)
	require.NoError(t, store.CommitHandoff(t.Context(), server.URL, server.ID, uuid.NewString()))
	require.ErrorContains(t, refuseProtected(t.Context(), "alpamon.conf", server), "alpamon register --force")
	server.URL = "https://c.example.com"
	err = refuseProtected(t.Context(), "alpamon.conf", server)
	require.ErrorIs(t, err, identity.ErrOtherServer)
	require.ErrorContains(t, err, "url = https://a.example.com and id = "+server.ID+" back")
}
