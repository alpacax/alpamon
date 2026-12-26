// Package pkgsigntest holds the local RSA signer and helpers for tests. No
// command imports it, so no command can sign with a local key.
package pkgsigntest

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/internal/pkgsign"
)

// requireGPGVEnv, set to 1, makes a missing gpgv fail the test instead of
// skipping it.
const requireGPGVEnv = "PKGSIGN_REQUIRE_GPGV"

// UserID is the user ID of every test key.
const UserID = "Test Package Signing <packages@example.invalid>"

const keyCount = 3

// Created is the creation time of every test key.
var Created = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

var localKeys = sync.OnceValues(func() ([]*rsa.PrivateKey, error) {
	keys := make([]*rsa.PrivateKey, keyCount)
	errs := make([]error, keyCount)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Go(func() { keys[i], errs[i] = rsa.GenerateKey(rand.Reader, 4096) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return keys, nil
})

func local(t *testing.T, i int) crypto.Signer {
	t.Helper()
	keys, err := localKeys()
	require.NoError(t, err)
	return keys[i]
}

// Current returns the local RSA key that stands for the current signing key.
// Every call in one test binary returns the same key.
func Current(t *testing.T) crypto.Signer { return local(t, 0) }

// Next returns the key that stands for the next signing key.
func Next(t *testing.T) crypto.Signer { return local(t, 1) }

// Unknown returns a key that belongs in no key file.
func Unknown(t *testing.T) crypto.Signer { return local(t, 2) }

// Export exports signer's public key with the test creation time and user ID.
func Export(t *testing.T, signer crypto.Signer) *pkgsign.KeyFile {
	t.Helper()
	k, err := pkgsign.ExportKey(signer, pkgsign.KeyOptions{Created: Created, UserID: UserID, Hash: crypto.SHA256})
	require.NoError(t, err)
	return k
}

// Bundle returns the key file with the current and the next key.
func Bundle(t *testing.T) *pkgsign.KeyFile {
	t.Helper()
	b, err := pkgsign.Bundle(Export(t, Current(t)), Export(t, Next(t)))
	require.NoError(t, err)
	return b
}

// GPGV runs gpgv against a binary keyring and returns its output. files are
// the signature and, for a detached one, the signed data.
func GPGV(t *testing.T, keyring []byte, files ...[]byte) (string, error) {
	t.Helper()
	bin, err := exec.LookPath("gpgv")
	if err != nil {
		if os.Getenv(requireGPGVEnv) == "1" {
			require.NoError(t, err, "gpgv is required by %s", requireGPGVEnv)
		}
		t.Skip("gpgv is not installed")
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "keyring.gpg"), keyring, 0o600))
	// Relative paths: the gpgv in Git for Windows refuses a keyring path with a
	// colon. Without the "./" it would look in its home directory.
	args := []string{"--homedir", ".", "--keyring", "./keyring.gpg"}
	for i, data := range files {
		name := "file" + string(rune('0'+i))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
		args = append(args, name)
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	return out.String(), err
}
