package identity

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testOtherWorkspace = "24681357-9abc-def0-1234-001122334455"

var testRegistration = Registration{Name: "test", Platform: "debian", Fingerprint: Fingerprint{Version: 1, Platform: "linux"}}

func emptyStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "alpamon.db")
	return reopen(t, &Store{}, path), path
}

func sealedAttempt(t *testing.T, store *Store, workspace string) Attempt {
	t.Helper()
	attempt, err := store.NewRegistration(t.Context())
	require.NoError(t, err)
	registration := testRegistration
	registration.WorkspaceID = workspace
	attempt, err = store.SealRegistration(t.Context(), attempt.ID, registration)
	require.NoError(t, err)
	return attempt
}

func TestASentRegistrationStaysPendingInItsWorkspace(t *testing.T) {
	store, path := emptyStore(t)
	first := sealedAttempt(t, store, testWorkspace)
	other := sealedAttempt(t, store, testOtherWorkspace)
	assert.NotEqual(t, first.PublicKey, other.PublicKey)
	secret, err := store.RegistrationSecret(t.Context(), first.ID)
	require.NoError(t, err)
	assert.Equal(t, first.ClientNonce, secretCommitment([]byte(secret)))

	store = reopen(t, store, path)
	for workspace, want := range map[string]Attempt{testWorkspace: first, testOtherWorkspace: other} {
		pending, found, err := store.PendingRegistration(t.Context(), workspace)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, want.ID, pending.ID)
		assert.Equal(t, want.PublicKey, pending.PublicKey)
		assert.Equal(t, want.ClientNonce, pending.ClientNonce)
		assert.True(t, pending.Sealed)
		assert.Empty(t, pending.ServerID)
	}
	attempt, err := store.NewRegistration(t.Context())
	require.NoError(t, err)
	registration := testRegistration
	registration.WorkspaceID = testWorkspace
	_, err = store.SealRegistration(t.Context(), attempt.ID, registration)
	require.Error(t, err, "a second registration was sent before the first one ended")

	require.NoError(t, store.AbandonRegistration(t.Context(), first.ID))
	_, found, err := store.PendingRegistration(t.Context(), testWorkspace)
	require.NoError(t, err)
	assert.False(t, found)
	_, found, err = store.PendingRegistration(t.Context(), testOtherWorkspace)
	require.NoError(t, err)
	assert.True(t, found)
	reopen(t, store, path)
}

// Every step of a registration can be the last one before a crash.
func TestABoundRegistrationStaysPendingUntilItIsConfigured(t *testing.T) {
	store, path := emptyStore(t)
	attempt := sealedAttempt(t, store, testWorkspace)
	require.NoError(t, store.BindRegistration(t.Context(), attempt.ID, testWorkspace, testServer, true))
	store = reopen(t, store, path)
	pending, found, err := store.PendingRegistration(t.Context(), testWorkspace)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, testServer, pending.ServerID)
	assert.Equal(t, attempt.ID, pending.ID)

	require.NoError(t, store.FinishRegistration(t.Context(), testServer))
	_, found, err = store.PendingRegistration(t.Context(), testWorkspace)
	require.NoError(t, err)
	assert.False(t, found)
	store = reopen(t, store, path)
	binding, err := store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	assert.NotNil(t, binding.RegisteredOn, "the server never admitted this registration")
	assert.Equal(t, []string{attempt.PublicKey}, publicKeys(t, store, testServer))
	require.NoError(t, store.AbandonRegistration(t.Context(), attempt.ID))
	assert.Equal(t, []string{attempt.PublicKey}, publicKeys(t, store, testServer), "a configured server lost its identity")
	require.ErrorIs(t, store.FinishRegistration(t.Context(), testTarget), ErrNotBound)
}

// Its server exists, so it still belongs to the host that registered.
func TestAnAbandonedBindingKeepsItsHost(t *testing.T) {
	store, path := emptyStore(t)
	attempt := sealedAttempt(t, store, testWorkspace)
	require.NoError(t, store.BindRegistration(t.Context(), attempt.ID, testWorkspace, testServer, true))
	require.NoError(t, store.AbandonRegistration(t.Context(), attempt.ID))
	store = reopen(t, store, path)
	_, found, err := store.PendingRegistration(t.Context(), testWorkspace)
	require.NoError(t, err)
	assert.False(t, found)
	binding, err := store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	assert.NotNil(t, binding.RegisteredOn)
	sealedAttempt(t, store, testWorkspace)
}

// A disk can be copied at any time, so what was never sent is not used again.
func TestAnUnsentAttemptIsNotReused(t *testing.T) {
	for name, prepare := range map[string]func(*testing.T, *Store) Attempt{
		"prepared": func(t *testing.T, store *Store) Attempt {
			attempt, err := store.NewRegistration(t.Context())
			require.NoError(t, err)
			return attempt
		},
		"sealed without a workspace": func(t *testing.T, store *Store) Attempt { return sealedAttempt(t, store, "") },
		"body written before the crash": func(t *testing.T, store *Store) Attempt {
			attempt, err := store.NewRegistration(t.Context())
			require.NoError(t, err)
			row, err := store.client.IdentityRecord.Get(t.Context(), attempt.ID)
			require.NoError(t, err)
			material, err := store.readMaterial(row)
			require.NoError(t, err)
			body, err := registrationBytes(attempt.ID, testRegistration, material)
			require.NoError(t, err)
			require.NoError(t, store.writeChecksummed(attempt.ID+".body", body))
			return attempt
		},
	} {
		t.Run(name, func(t *testing.T) {
			store, path := emptyStore(t)
			before := prepare(t, store)
			store = reopen(t, store, path)
			_, found, err := store.PendingRegistration(t.Context(), testWorkspace)
			require.NoError(t, err)
			assert.False(t, found)
			after, err := store.NewRegistration(t.Context())
			require.NoError(t, err)
			assert.NotEqual(t, before.ID, after.ID)
			assert.NotEqual(t, before.PublicKey, after.PublicKey)
			assert.NotEqual(t, before.ClientNonce, after.ClientNonce)
			reopen(t, store, path)
		})
	}
}

func TestSameHost(t *testing.T) {
	for name, tc := range map[string]struct {
		a, b        Fingerprint
		same, known bool
	}{
		"same firmware":                      {Fingerprint{Firmware: "a", OSInstall: "x"}, Fingerprint{Firmware: "a", OSInstall: "y", MAC: "m"}, true, true},
		"other firmware":                     {Fingerprint{Firmware: "a", OSInstall: "x"}, Fingerprint{Firmware: "b", OSInstall: "x"}, false, true},
		"same firmware on another instance":  {Fingerprint{Firmware: "a", Cloud: "1"}, Fingerprint{Firmware: "a", Cloud: "2"}, false, true},
		"same instance with other firmware":  {Fingerprint{Firmware: "a", Cloud: "1"}, Fingerprint{Firmware: "b", Cloud: "1"}, false, true},
		"same instance, firmware unreadable": {Fingerprint{Firmware: "a", Cloud: "1"}, Fingerprint{Cloud: "1"}, true, true},
		"firmware unreadable":                {Fingerprint{Firmware: "a", OSInstall: "x"}, Fingerprint{OSInstall: "x"}, false, false},
		"nothing in common":                  {Fingerprint{Firmware: "a"}, Fingerprint{Cloud: "1"}, false, false},
		"same installation only":             {Fingerprint{OSInstall: "x", MAC: "m"}, Fingerprint{OSInstall: "x", MAC: "m"}, false, false},
		"other installation":                 {Fingerprint{OSInstall: "x", MAC: "m"}, Fingerprint{OSInstall: "y", MAC: "m"}, false, true},
		"only a network card":                {Fingerprint{MAC: "m"}, Fingerprint{MAC: "m"}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			for _, pair := range [][2]Fingerprint{{tc.a, tc.b}, {tc.b, tc.a}} {
				same, known := SameHost(pair[0], pair[1])
				assert.Equal(t, tc.same, same)
				assert.Equal(t, tc.known, known)
			}
		})
	}
}

// Containers on one machine share its firmware, so nothing may move between them.
func TestAnotherOSInstallationIsNeverTheSame(t *testing.T) {
	for name, tc := range map[string]struct {
		a, b        Fingerprint
		same, known bool
	}{
		"the same host":            {Fingerprint{Firmware: "f", OSInstall: "x"}, Fingerprint{Firmware: "f", OSInstall: "x"}, true, true},
		"another container":        {Fingerprint{Firmware: "f", OSInstall: "x"}, Fingerprint{Firmware: "f", OSInstall: "y"}, false, false},
		"container without a UUID": {Fingerprint{OSInstall: "x"}, Fingerprint{OSInstall: "y"}, false, false},
		"container in the cloud":   {Fingerprint{Cloud: "c", OSInstall: "x"}, Fingerprint{Cloud: "c", OSInstall: "y"}, false, false},
		"another machine":          {Fingerprint{Firmware: "f", OSInstall: "x"}, Fingerprint{Firmware: "g", OSInstall: "y"}, false, true},
		"an image of the machine":  {Fingerprint{Firmware: "f", OSInstall: "x"}, Fingerprint{Firmware: "g", OSInstall: "x"}, false, true},
		"no OS installation ID":    {Fingerprint{Firmware: "f", OSInstall: "x"}, Fingerprint{Firmware: "f"}, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			for _, pair := range [][2]Fingerprint{{tc.a, tc.b}, {tc.b, tc.a}} {
				same, known := SameInstallation(pair[0], pair[1])
				assert.Equal(t, tc.same, same)
				assert.Equal(t, tc.known, known)
			}
		})
	}
}

// releasedScope is what v2.12.0 accepts. It does not start on any other record.
func releasedScope(scope, recordID string) bool {
	if scope == "registration" || scope == "installation" {
		return true
	}
	kind, id, found := strings.Cut(scope, "/")
	if kind == "registration" {
		return id == recordID
	}
	return found && (kind == "incumbent" || kind == "candidate" || kind == "handoff") && validID(id)
}

func TestAReleasedAgentOpensTheStoreAgain(t *testing.T) {
	store, _ := boundStore(t)
	check := func() {
		rows, err := store.client.IdentityRecord.Query().All(t.Context())
		require.NoError(t, err)
		for _, row := range rows {
			assert.True(t, releasedScope(row.Scope, row.ID), "unknown scope %s", row.Scope)
		}
	}
	require.NoError(t, store.NewRecoveryKey(t.Context(), testServer, Fingerprint{Version: 1, Platform: "linux"}))
	check()
	binding, err := store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	require.NoError(t, store.AcceptKey(t.Context(), testServer, binding.Recovery.Key))
	check()
}

func TestARecoveryKeyBecomesTheOnlyKey(t *testing.T) {
	store, path := boundStore(t)
	host := Fingerprint{Version: 1, Platform: "linux", Firmware: strings.Repeat("A", 43)}
	for range 2 {
		require.NoError(t, store.NewRecoveryKey(t.Context(), testServer, host))
	}
	require.NoError(t, store.Close())
	store, err := OpenAt(t.Context(), path)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	binding, err := store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	require.NotNil(t, binding.Recovery)
	assert.Equal(t, host, binding.Recovery.Host)
	require.NotNil(t, binding.RegisteredOn)
	assert.NotContains(t, binding.Keys, binding.Recovery.Key)
	keys := func() int {
		entries, err := os.ReadDir(filepath.Join(filepath.Dir(path), materialDirName))
		require.NoError(t, err)
		return len(entries)
	}
	kept := keys()

	require.NoError(t, store.AcceptKey(t.Context(), testServer, binding.Recovery.Key))
	accepted, err := store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	require.Len(t, accepted.Keys, 1)
	assert.Equal(t, binding.Recovery.PublicKey, accepted.Keys[0].PublicKey)
	assert.Nil(t, accepted.Recovery)
	assert.Nil(t, accepted.RegisteredOn)
	require.NoError(t, store.NewRecoveryKey(t.Context(), testServer, host))
	require.NoError(t, store.DropRecoveryKey(t.Context(), testServer))
	accepted, err = store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	assert.Nil(t, accepted.Recovery)
	assert.Equal(t, kept, keys(), "a replaced or dropped key is deleted")
}

func TestAViewReadsBesideTheDaemon(t *testing.T) {
	store, path := boundStore(t)
	candidate, err := store.ProposeCandidate(t.Context(), testServer, testAssignment)
	require.NoError(t, err)

	view, err := OpenView(path)
	require.NoError(t, err)
	protected, err := view.Protected(t.Context(), testServer)
	require.NoError(t, err)
	assert.True(t, protected)
	protected, err = view.Protected(t.Context(), testTarget)
	require.NoError(t, err)
	assert.False(t, protected)
	unfinished, err := view.Unfinished(t.Context())
	require.NoError(t, err)
	assert.True(t, unfinished)
	unconfigured, err := view.Unconfigured(t.Context(), testServer)
	require.NoError(t, err)
	assert.True(t, unconfigured)
	require.NoError(t, store.FinishRegistration(t.Context(), testServer))
	unfinished, err = view.Unfinished(t.Context())
	require.NoError(t, err)
	assert.False(t, unfinished)
	sealedAttempt(t, store, testOtherWorkspace)
	unfinished, err = view.Unfinished(t.Context())
	require.NoError(t, err)
	assert.True(t, unfinished)

	binding, err := view.Binding(t.Context(), testServer)
	require.NoError(t, err)
	require.NotNil(t, binding.Candidate)
	assert.Equal(t, candidate.PublicKey, binding.Candidate.PublicKey)
	challenge := ChallengeIssuance{Purpose: "recover", WorkspaceID: testWorkspace, SourceID: testServer, ClientNonce: candidate.PublicKey}
	want, err := candidate.SignChallenge(t.Context(), challenge)
	require.NoError(t, err)
	got, err := binding.Candidate.SignChallenge(t.Context(), challenge)
	require.NoError(t, err)
	assert.Equal(t, want, got)
	require.Error(t, view.store.SetCase(t.Context(), testServer, testAssignment), "a view changed the store")
	require.NoError(t, view.Close())
	_, err = binding.Candidate.SignChallenge(t.Context(), challenge)
	require.ErrorIs(t, err, ErrStoreClosed)
}

func TestAViewOfAnOlderInstallationIsEmpty(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "alpamon.db")
	old := filepath.Join(t.TempDir(), "alpamon.db")
	database, err := sql.Open("sqlite", old)
	require.NoError(t, err)
	_, err = database.Exec("CREATE TABLE identity_records (id TEXT, scope TEXT, state TEXT)")
	require.NoError(t, err)
	require.NoError(t, database.Close())
	for _, path := range []string{missing, old} {
		view, err := OpenView(path)
		require.NoError(t, err)
		protected, err := view.Protected(t.Context(), testServer)
		require.NoError(t, err)
		assert.False(t, protected)
		unfinished, err := view.Unfinished(t.Context())
		require.NoError(t, err)
		assert.False(t, unfinished)
		_, err = view.Binding(t.Context(), testServer)
		require.ErrorIs(t, err, ErrNotBound)
		require.NoError(t, view.Close())
	}
	_, err = os.Stat(missing)
	assert.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, os.WriteFile(missing, []byte(strings.Repeat("not a database", 100)), 0o600))
	for _, used := range []bool{false, true} {
		if used {
			require.NoError(t, os.MkdirAll(filepath.Join(filepath.Dir(missing), materialDirName, "key"), 0o700))
		}
		view, err := OpenView(missing)
		require.NoError(t, err)
		_, err = view.Protected(t.Context(), testServer)
		assert.Equal(t, used, err != nil, "a broken database matters only where a key was kept")
		require.NoError(t, view.Close())
	}
}
