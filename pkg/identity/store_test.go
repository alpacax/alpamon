package identity

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testAssignment = "a0064001-4537-4855-a1ee-ad104cb2dd29"

func TestAttemptAndRoleKeySurviveCrashBeforeSend(t *testing.T) {
	ctx := t.Context()
	if path := os.Getenv("ALPAMON_TEST_IDENTITY_CRASH_PATH"); path != "" {
		store, err := OpenAt(ctx, path)
		require.NoError(t, err)
		attempt, err := store.PrepareRegistration(ctx)
		require.NoError(t, err)
		attempt, err = store.SealRegistration(ctx, attempt.ID, Registration{
			Name: "test", Platform: "debian", Fingerprint: Fingerprint{Version: 1, Platform: "linux"},
		})
		require.NoError(t, err)
		role, err := store.ProposeRoleKey(ctx, "incumbent", testAssignment)
		require.NoError(t, err)
		body, err := store.RegistrationBody(ctx, attempt.ID)
		require.NoError(t, err)
		digest := sha256.Sum256(body)
		require.NoError(t, os.WriteFile(path+".public",
			[]byte(attempt.ID+"\n"+attempt.PublicKey+"\n"+attempt.ClientNonce+"\n"+role.PublicKey+"\n"+hex.EncodeToString(digest[:])), 0o600))
		os.Exit(23) // Skip the journal and lock close path.
	}

	path := filepath.Join(t.TempDir(), "alpamon.db")
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAttemptAndRoleKeySurviveCrashBeforeSend$")
	cmd.Env = append(os.Environ(), "ALPAMON_TEST_IDENTITY_CRASH_PATH="+path)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "%s", output)
	require.Equal(t, 23, exit.ExitCode(), "%s", output)

	before, err := os.ReadFile(path + ".public")
	require.NoError(t, err)
	store, err := OpenAt(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	attempt, err := store.PrepareRegistration(ctx)
	require.NoError(t, err)
	body, err := store.RegistrationBody(ctx, attempt.ID)
	require.NoError(t, err)
	role, err := store.ProposeRoleKey(ctx, "incumbent", testAssignment)
	require.NoError(t, err)
	digest := sha256.Sum256(body)
	assert.Equal(t, string(before), attempt.ID+"\n"+attempt.PublicKey+"\n"+attempt.ClientNonce+"\n"+role.PublicKey+"\n"+hex.EncodeToString(digest[:]))
	retry, err := store.SealRegistration(ctx, attempt.ID, Registration{
		Name: "test", Platform: "debian", Fingerprint: Fingerprint{Version: 1, Platform: "linux"},
	})
	require.NoError(t, err)
	retryBody, err := store.RegistrationBody(ctx, retry.ID)
	require.NoError(t, err)
	assert.True(t, string(body) == string(retryBody), "the retry must retain the exact registration body")
	assert.NotEqual(t, attempt.PublicKey, role.PublicKey)
}

func TestInterruptedIdentityWritesRecover(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "alpamon.db")
	store, err := OpenAt(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := store.Close(); err != ErrStoreClosed {
			assert.NoError(t, err)
		}
	})

	attempt, err := store.PrepareRegistration(ctx)
	require.NoError(t, err)
	row, err := store.client.IdentityRecord.Get(ctx, attempt.ID)
	require.NoError(t, err)
	material, err := store.readMaterial(row)
	require.NoError(t, err)
	registration := Registration{Name: "test", Platform: "debian", Fingerprint: Fingerprint{Version: 1, Platform: "linux"}}
	body, err := registrationBytes(attempt.ID, registration, material)
	require.NoError(t, err)
	digest := sha256.Sum256(body)
	require.NoError(t, writeProtected(store.files, attempt.ID+".body", append(body, digest[:]...)))

	roleID := uuid.NewString()
	_, err = store.client.IdentityRecord.Create().SetID(roleID).SetScope("candidate/" + testAssignment).Save(ctx)
	require.NoError(t, err)
	temp := roleID + ".material.tmp"
	file, err := createProtectedFile(store.files, temp)
	require.NoError(t, err)
	_, err = file.Write([]byte("partial"))
	require.NoError(t, err)
	require.NoError(t, file.Close())
	require.NoError(t, store.Close())

	replacement, err := OpenAt(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, replacement.Close()) })
	_, err = replacement.files.Lstat(temp)
	assert.ErrorIs(t, err, os.ErrNotExist)
	recovered, err := replacement.RegistrationBody(ctx, attempt.ID)
	require.NoError(t, err)
	assert.True(t, string(body) == string(recovered), "the interrupted attempt must retain the exact body")
	role, err := replacement.ProposeRoleKey(ctx, "candidate", testAssignment)
	require.NoError(t, err)
	assert.NotEmpty(t, role.PublicKey)
	assert.Equal(t, roleID, role.recordID)
}

func TestStoreRefusesUseAfterClose(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "alpamon.db")
	store, err := OpenAt(ctx, path)
	require.NoError(t, err)
	key, err := store.InstallationKey(ctx)
	require.NoError(t, err)
	attempt, err := store.PrepareRegistration(ctx)
	require.NoError(t, err)
	client, err := store.Client()
	require.NoError(t, err)
	before, err := client.IdentityRecord.Query().Count(ctx)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	assert.ErrorIs(t, store.Close(), ErrStoreClosed)

	_, err = store.Client()
	assert.ErrorIs(t, err, ErrStoreClosed)
	_, err = store.InstallationKey(ctx)
	assert.ErrorIs(t, err, ErrStoreClosed)
	_, err = store.PrepareRegistration(ctx)
	assert.ErrorIs(t, err, ErrStoreClosed)
	_, err = store.SealRegistration(ctx, attempt.ID, Registration{})
	assert.ErrorIs(t, err, ErrStoreClosed)
	assert.ErrorIs(t, store.CompleteRegistration(ctx, attempt.ID), ErrStoreClosed)
	_, err = store.RegistrationBody(ctx, attempt.ID)
	assert.ErrorIs(t, err, ErrStoreClosed)
	_, err = store.ProposeRoleKey(ctx, "incumbent", testAssignment)
	assert.ErrorIs(t, err, ErrStoreClosed)
	_, err = store.PrepareHandoff(ctx, testAssignment)
	assert.ErrorIs(t, err, ErrStoreClosed)
	_, err = key.SignProof(ctx, Proof{})
	assert.ErrorIs(t, err, ErrStoreClosed)
	_, err = key.SignChallenge(ctx, ChallengeIssuance{})
	assert.ErrorIs(t, err, ErrStoreClosed)

	replacement, err := OpenAt(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, replacement.Close()) })
	client, err = replacement.Client()
	require.NoError(t, err)
	after, err := client.IdentityRecord.Query().Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

func TestCompletedRegistrationAllowsNewAttempt(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "alpamon.db")
	store, err := OpenAt(ctx, path)
	require.NoError(t, err)
	attempt, err := store.PrepareRegistration(ctx)
	require.NoError(t, err)
	require.Error(t, store.CompleteRegistration(ctx, attempt.ID))
	registration := Registration{Name: "test", Platform: "debian", Fingerprint: Fingerprint{Version: 1, Platform: "linux"}}
	_, err = store.SealRegistration(ctx, attempt.ID, registration)
	require.NoError(t, err)
	pending, err := store.PrepareRegistration(ctx)
	require.NoError(t, err)
	assert.Equal(t, attempt.ID, pending.ID)
	body, err := store.RegistrationBody(ctx, attempt.ID)
	require.NoError(t, err)
	require.NoError(t, store.CompleteRegistration(ctx, attempt.ID))
	require.NoError(t, store.CompleteRegistration(ctx, attempt.ID))
	require.NoError(t, store.Close())

	next, err := OpenAt(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, next.Close()) })
	renewal, err := next.PrepareRegistration(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, attempt.ID, renewal.ID)
	assert.NotEqual(t, attempt.PublicKey, renewal.PublicKey)
	registration.Intent = "renew"
	_, err = next.SealRegistration(ctx, renewal.ID, registration)
	require.NoError(t, err)
	require.NoError(t, next.CompleteRegistration(ctx, attempt.ID))
	recovered, err := next.RegistrationBody(ctx, attempt.ID)
	require.NoError(t, err)
	assert.True(t, string(body) == string(recovered), "completion must retain the sealed body")
}

func TestMissingDatabaseWithEmptyIdentityDirectory(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "alpamon.db")
	files, err := openProtectedFiles(root)
	require.NoError(t, err)
	require.NoError(t, files.Close())

	store, err := OpenAt(t.Context(), path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	assert.FileExists(t, path)
}

func TestMissingDatabaseKeepsProtectedState(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	path := filepath.Join(root, "alpamon.db")
	store, err := OpenAt(ctx, path)
	require.NoError(t, err)
	key, err := store.InstallationKey(ctx)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	require.NoError(t, os.Remove(path))

	_, err = OpenAt(ctx, path)
	require.ErrorContains(t, err, "identity journal database")
	assert.ErrorContains(t, err, materialDirName)
	assert.ErrorContains(t, err, lockFilename)
	assert.ErrorContains(t, err, "purge and reinstall")
	_, err = os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.FileExists(t, filepath.Join(root, materialDirName, key.recordID+".material"))
	assert.FileExists(t, filepath.Join(root, lockFilename))
}

// breakTables runs statements on the closed database at path.
func breakTables(t *testing.T, path string, statements ...string) {
	t.Helper()
	database, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	for _, statement := range statements {
		_, err := database.Exec(statement)
		require.NoError(t, err)
	}
	require.NoError(t, database.Close())
}

// What the identity tables cannot say, the empty identity directory does: this
// installation has no key, so no server is bound to it.
func TestBrokenIdentityTablesDoNotStopAnUnboundInstallation(t *testing.T) {
	for name, statements := range map[string][]string{
		"records cannot be created":  {"CREATE TABLE identity_records (x TEXT)"},
		"bindings cannot be created": {"CREATE TABLE identity_bindings (x TEXT)"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "alpamon.db")
			breakTables(t, path, statements...)
			for range 2 {
				store, err := OpenAt(t.Context(), path)
				require.NoError(t, err)
				_, err = store.Binding(t.Context(), testServer)
				require.ErrorIs(t, err, ErrNotBound)
				_, found, err := store.PendingHandoff(t.Context(), testServer)
				require.NoError(t, err)
				assert.False(t, found)
				client, err := store.Client()
				require.NoError(t, err)
				_, err = client.CPU.Query().Count(t.Context())
				require.NoError(t, err, "the rest of the database is in use")
				require.NoError(t, store.Close())
			}
		})
	}
}

func TestBrokenIdentityTablesStopABoundInstallation(t *testing.T) {
	for name, statements := range map[string][]string{
		"records are gone":        {"DROP TABLE identity_records"},
		"records are unreadable":  {"ALTER TABLE identity_records RENAME COLUMN scope TO x"},
		"bindings are gone":       {"DROP TABLE identity_bindings"},
		"bindings are unreadable": {"ALTER TABLE identity_bindings RENAME COLUMN active_record TO x"},
	} {
		t.Run(name, func(t *testing.T) {
			store, path := boundStore(t)
			require.NoError(t, store.Close())
			breakTables(t, path, statements...)
			_, err := OpenAt(t.Context(), path)
			require.Error(t, err)

			// Without the files the binding alone still shows that there was a key.
			if name == "bindings are unreadable" {
				require.NoError(t, os.RemoveAll(filepath.Join(filepath.Dir(path), materialDirName)))
				_, err := OpenAt(t.Context(), path)
				require.Error(t, err)
			}
		})
	}
}
