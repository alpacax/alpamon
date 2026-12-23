package identity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/db/ent"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testWorkspace = "13572468-9abc-def0-1234-001122334455"
	testServer    = "d217ae32-a82a-4327-9265-d43cef2efef0"
	testTarget    = "0f3f0e5e-7a3b-4c79-9a43-0d1c2b7e5a10"
)

func boundStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "alpamon.db")
	store, err := OpenAt(t.Context(), path)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := store.Close(); !errors.Is(err, ErrStoreClosed) {
			assert.NoError(t, err)
		}
	})
	attempt, err := store.PrepareRegistration(t.Context())
	require.NoError(t, err)
	attempt, err = store.SealRegistration(t.Context(), attempt.ID, Registration{
		Name: "test", Platform: "debian", Fingerprint: Fingerprint{Version: 1, Platform: "linux"},
	})
	require.NoError(t, err)
	require.NoError(t, store.BindRegistration(t.Context(), attempt.ID, testWorkspace, testServer, true))
	return store, path
}

func reopen(t *testing.T, store *Store, path string) *Store {
	t.Helper()
	if err := store.Close(); !errors.Is(err, ErrStoreClosed) {
		require.NoError(t, err)
	}
	next, err := OpenAt(context.Background(), path)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := next.Close(); !errors.Is(err, ErrStoreClosed) {
			assert.NoError(t, err)
		}
	})
	return next
}

func publicKeys(t *testing.T, store *Store, server string) []string {
	t.Helper()
	binding, err := store.Binding(t.Context(), server)
	require.NoError(t, err)
	var keys []string
	for _, key := range binding.Keys {
		keys = append(keys, key.PublicKey)
	}
	return keys
}

func TestBindRegistrationIsIdempotentAndScopedToItsServer(t *testing.T) {
	ctx := t.Context()
	store, path := boundStore(t)
	store = reopen(t, store, path)

	binding, err := store.Binding(ctx, testServer)
	require.NoError(t, err)
	assert.Equal(t, testWorkspace, binding.WorkspaceID)
	assert.True(t, binding.SkipCloud)
	assert.Len(t, binding.Keys, 1)
	assert.Nil(t, binding.Candidate)
	row, err := store.client.IdentityBinding.Get(ctx, testServer)
	require.NoError(t, err)
	require.NoError(t, store.BindRegistration(ctx, row.ActiveRecord, testWorkspace, testServer, true))
	require.Error(t, store.BindRegistration(ctx, row.ActiveRecord, testTarget, testServer, true))

	next, err := store.PrepareRegistration(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, row.ActiveRecord, next.ID, "a completed attempt must not be used again")
	require.Error(t, store.BindRegistration(ctx, next.ID, testWorkspace, testTarget, false), "an unsealed attempt was bound")
	_, err = store.Binding(ctx, testTarget)
	require.ErrorIs(t, err, ErrNotBound)
}

// Every state a crash can leave has to hold the key that the server accepts,
// whichever side of the crash that was.
func TestKeysSurviveACrashAfterEachStep(t *testing.T) {
	ctx := t.Context()
	store, path := boundStore(t)
	active := publicKeys(t, store, testServer)[0]

	// Before the proposal is linked, nothing was sent, so only the old key counts.
	failure := errors.New("disk full")
	store.client.IdentityBinding.Use(func(ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(context.Context, ent.Mutation) (ent.Value, error) { return nil, failure })
	})
	_, _, err := store.ProposeIncumbent(ctx, testServer, uuid.NewString(), true)
	require.ErrorIs(t, err, failure, "an unsaved key must not be proposed")
	store = reopen(t, store, path)
	assert.Equal(t, []string{active}, publicKeys(t, store, testServer))

	first, _, err := store.ProposeIncumbent(ctx, testServer, uuid.NewString(), true)
	require.NoError(t, err)
	store = reopen(t, store, path)
	assert.Equal(t, []string{first.PublicKey, active}, publicKeys(t, store, testServer))

	shared, _, err := store.ProposeIncumbent(ctx, testServer, uuid.NewString(), false)
	require.NoError(t, err)
	assert.Equal(t, first.PublicKey, shared.PublicKey, "concurrent probes share a proposal")
	second, _, err := store.ProposeIncumbent(ctx, testServer, uuid.NewString(), true)
	require.NoError(t, err)
	store = reopen(t, store, path)
	want := []string{second.PublicKey, first.PublicKey, active}
	require.Equal(t, want, publicKeys(t, store, testServer))

	binding, err := store.Binding(ctx, testServer)
	require.NoError(t, err)
	store.client.IdentityBinding.Use(func(ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(context.Context, ent.Mutation) (ent.Value, error) { return nil, failure })
	})
	require.ErrorIs(t, store.AcceptKey(ctx, testServer, binding.Keys[1]), failure)
	store = reopen(t, store, path)
	require.Equal(t, want, publicKeys(t, store, testServer), "a failed write must keep every key")

	binding, err = store.Binding(ctx, testServer)
	require.NoError(t, err)
	require.NoError(t, store.AcceptKey(ctx, testServer, binding.Keys[1]))
	store = reopen(t, store, path)
	assert.Equal(t, []string{first.PublicKey}, publicKeys(t, store, testServer))
	binding, err = store.Binding(ctx, testServer)
	require.NoError(t, err)
	_, err = binding.Keys[0].SignProof(ctx, Proof{
		Purpose: "connect", WorkspaceID: testWorkspace, SubjectID: testServer, ChallengeID: uuid.NewString(),
		Nonce: "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8", Method: "GET", Path: "/ws/servers/backhaul/",
		Fingerprint: Fingerprint{Version: 1, Platform: "linux"},
	})
	require.NoError(t, err)
}

func TestPurgeSurvivesACrashAfterEachStep(t *testing.T) {
	ctx := t.Context()
	store, path := boundStore(t)
	proposed, _, err := store.ProposeIncumbent(ctx, testServer, uuid.NewString(), true)
	require.NoError(t, err)
	binding, err := store.Binding(ctx, testServer)
	require.NoError(t, err)
	failure := errors.New("interrupted")
	step := 0
	store.client.IdentityRecord.Use(func(next ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(ctx context.Context, m ent.Mutation) (ent.Value, error) {
			if step++; step == 2 { // the file is gone, the record is not
				return nil, failure
			}
			return next.Mutate(ctx, m)
		})
	})
	require.ErrorIs(t, store.AcceptKey(ctx, testServer, binding.Keys[1]), failure)
	_, err = os.Stat(filepath.Join(filepath.Dir(path), materialDirName, proposed.recordID+".material"))
	require.ErrorIs(t, err, os.ErrNotExist)

	store = reopen(t, store, path)
	assert.Equal(t, []string{binding.Keys[1].PublicKey}, publicKeys(t, store, testServer))
	_, _, err = store.ProposeIncumbent(ctx, testServer, uuid.NewString(), true)
	require.NoError(t, err)
	binding, err = store.Binding(ctx, testServer)
	require.NoError(t, err)
	require.NoError(t, store.AcceptKey(ctx, testServer, binding.Keys[0]))
	count, err := store.client.IdentityRecord.Query().Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, count, "only the registration and the active key remain")
}

// A record must outlive its file, or a crash could leave a file without a record.
func TestARecordStaysUntilItsFileIsKnownToBeGone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a directory in use cannot be renamed on Windows")
	}
	store, path := boundStore(t)
	key, err := store.ProposeCandidate(t.Context(), testServer, uuid.NewString())
	require.NoError(t, err)
	directory := filepath.Join(filepath.Dir(path), materialDirName)
	require.NoError(t, os.Rename(directory, directory+".away")) // it can no longer be synced by its name
	require.Error(t, store.DropClaim(t.Context(), testServer))
	_, err = os.Stat(filepath.Join(directory+".away", key.recordID+".material"))
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = store.client.IdentityRecord.Get(t.Context(), key.recordID)
	require.NoError(t, err)
	require.NoError(t, os.Rename(directory+".away", directory))
	store = reopen(t, store, path)
	require.NoError(t, store.DropClaim(t.Context(), testServer))
	_, err = store.client.IdentityRecord.Get(t.Context(), key.recordID)
	require.True(t, ent.IsNotFound(err))
}

func TestProposalsAreBounded(t *testing.T) {
	store, _ := boundStore(t)
	var newest Key
	for i := range maxProposals {
		key, last, err := store.ProposeIncumbent(t.Context(), testServer, uuid.NewString(), true)
		require.NoError(t, err)
		assert.Equal(t, i == maxProposals-1, last)
		newest = key
	}
	_, last, err := store.ProposeIncumbent(t.Context(), testServer, uuid.NewString(), true)
	require.ErrorIs(t, err, ErrTooManyProposals, "a key that a copy may hold is not proposed again")
	assert.True(t, last)
	shared, _, err := store.ProposeIncumbent(t.Context(), testServer, uuid.NewString(), false)
	require.NoError(t, err)
	assert.Equal(t, newest.PublicKey, shared.PublicKey)
	keys := publicKeys(t, store, testServer)
	assert.Len(t, keys, maxProposals+1, "the server may have accepted any of them")
	assert.Equal(t, newest.PublicKey, keys[0])
}

func TestCandidateKeyIsStableUntilAnAdmissionOrADroppedClaim(t *testing.T) {
	ctx := t.Context()
	store, path := boundStore(t)
	first, err := store.ProposeCandidate(ctx, testServer, uuid.NewString())
	require.NoError(t, err)
	require.NoError(t, store.SetCase(ctx, testServer, testAssignment))
	require.Error(t, store.SetCase(ctx, testServer, "not-a-uuid"))
	store = reopen(t, store, path)
	again, err := store.ProposeCandidate(ctx, testServer, uuid.NewString())
	require.NoError(t, err)
	assert.Equal(t, first.PublicKey, again.PublicKey)
	binding, err := store.Binding(ctx, testServer)
	require.NoError(t, err)
	assert.Equal(t, testAssignment, binding.CaseID)
	assert.Equal(t, first.PublicKey, binding.Candidate.PublicKey)
	assert.NotContains(t, publicKeys(t, store, testServer), first.PublicKey, "a candidate key never connects as the source")
	require.Error(t, store.AcceptKey(ctx, testServer, *binding.Candidate))

	require.NoError(t, store.SetCase(ctx, testServer, ""))
	binding, err = store.Binding(ctx, testServer)
	require.NoError(t, err)
	assert.Empty(t, binding.CaseID)
	require.NotNil(t, binding.Candidate)

	require.NoError(t, store.DropClaim(ctx, testServer))
	next, err := store.ProposeCandidate(ctx, testServer, uuid.NewString())
	require.NoError(t, err)
	assert.NotEqual(t, first.PublicKey, next.PublicKey)
	require.NoError(t, store.AcceptKey(ctx, testServer, binding.Keys[0]))
	binding, err = store.Binding(ctx, testServer)
	require.NoError(t, err)
	assert.Nil(t, binding.Candidate)
}

func TestHandoffReplacesTheSourceInOneWrite(t *testing.T) {
	ctx := t.Context()
	store, path := boundStore(t)
	require.Error(t, store.CommitHandoff(ctx, "https://alpacon.example.com", testServer, testTarget), "there is no claim yet")
	candidate, err := store.ProposeCandidate(ctx, testServer, uuid.NewString())
	require.NoError(t, err)
	require.NoError(t, store.SetCase(ctx, testServer, testAssignment))
	secret, err := store.PrepareHandoff(ctx, testAssignment)
	require.NoError(t, err)

	// The reply to the activation is lost and other keys are cleaned up.
	require.NoError(t, store.purge(ctx))
	store = reopen(t, store, path)
	again, err := store.PrepareHandoff(ctx, testAssignment)
	require.NoError(t, err)
	assert.True(t, secret == again, "a repeated activation must send the same secret")

	require.NoError(t, store.client.AccessEventOutbox.Create().SetID("event").SetPayload([]byte("{}")).
		SetCreatedAt(time.Now()).SetNextAttemptAt(time.Now()).Exec(ctx))
	require.NoError(t, store.client.CPU.Create().SetTimestamp(time.Now()).SetUsage(1).Exec(ctx))
	require.NoError(t, store.CommitHandoff(ctx, "https://alpacon.example.com", testServer, testTarget))
	store = reopen(t, store, path)
	_, err = store.Binding(ctx, testServer)
	require.ErrorIs(t, err, ErrReplaced)
	assert.Equal(t, []string{candidate.PublicKey}, publicKeys(t, store, testTarget))
	events, err := store.client.AccessEventOutbox.Query().Count(ctx)
	require.NoError(t, err)
	samples, err := store.client.CPU.Query().Count(ctx)
	require.NoError(t, err)
	assert.Zero(t, events+samples, "work buffered for the source must not reach the new server")

	handoff, pending, err := store.PendingHandoff(ctx, testServer)
	require.NoError(t, err)
	require.True(t, pending)
	assert.Equal(t, testTarget, handoff.ServerID)
	assert.Equal(t, "https://alpacon.example.com", handoff.ServerURL)
	assert.Equal(t, testServer, handoff.SourceID)
	assert.True(t, secret == handoff.Secret)
	binding, err := store.Binding(ctx, testTarget)
	require.NoError(t, err)
	require.NoError(t, store.AcceptKey(ctx, testTarget, binding.Keys[0]))
	for _, server := range []string{testServer, testTarget} {
		again, pending, err := store.PendingHandoff(ctx, server)
		require.NoError(t, err)
		assert.True(t, pending, "an admission does not show that the configuration was saved")
		assert.True(t, again == handoff)
	}

	require.NoError(t, store.FinishHandoff(ctx, testTarget))
	require.NoError(t, store.FinishHandoff(ctx, testTarget))
	store = reopen(t, store, path)
	_, pending, err = store.PendingHandoff(ctx, testTarget)
	require.NoError(t, err)
	assert.False(t, pending)
	_, _, err = store.PendingHandoff(ctx, testServer)
	require.ErrorIs(t, err, ErrReplaced)
	assert.Equal(t, []string{candidate.PublicKey}, publicKeys(t, store, testTarget))
	records, err := store.client.IdentityRecord.Query().Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, records, "only the registration and the key of the new server remain")
}

func TestHandoffCanReplaceTheInstallationOfTheSameServer(t *testing.T) {
	ctx := t.Context()
	store, path := boundStore(t)
	candidate, err := store.ProposeCandidate(ctx, testServer, uuid.NewString())
	require.NoError(t, err)
	require.NoError(t, store.SetCase(ctx, testServer, testAssignment))
	secret, err := store.PrepareHandoff(ctx, testAssignment)
	require.NoError(t, err)
	require.NoError(t, store.CommitHandoff(ctx, "https://alpacon.example.com", testServer, testServer))
	store = reopen(t, store, path)
	assert.Equal(t, []string{candidate.PublicKey}, publicKeys(t, store, testServer))
	handoff, pending, err := store.PendingHandoff(ctx, testServer)
	require.NoError(t, err)
	assert.True(t, pending)
	assert.True(t, handoff == Handoff{ServerURL: "https://alpacon.example.com", SourceID: testServer, ServerID: testServer, Secret: secret})
}

func TestClosedStoreGivesNoKeys(t *testing.T) {
	store, _ := boundStore(t)
	require.NoError(t, store.Close())
	_, err := store.Binding(t.Context(), testServer)
	require.ErrorIs(t, err, ErrStoreClosed)
	_, _, err = store.ProposeIncumbent(t.Context(), testServer, uuid.NewString(), true)
	require.ErrorIs(t, err, ErrStoreClosed)
	_, err = store.ProposeCandidate(t.Context(), testServer, uuid.NewString())
	require.ErrorIs(t, err, ErrStoreClosed)
	require.ErrorIs(t, store.BindRegistration(t.Context(), testAssignment, testWorkspace, testServer, false), ErrStoreClosed)
}
