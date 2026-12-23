package primary

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdmissionGivesALeaseThatRenews(t *testing.T) {
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	alpacon.grant = 400 * time.Millisecond
	agent := startAgent(t, alpacon, path)
	grant := agent.admitted(nil)
	header := grant.Apply(nil)
	socket := alpacon.current()
	secret, err := recode(socket.secret, base64.StdEncoding, base64.RawURLEncoding)
	require.NoError(t, err)
	assert.Equal(t, socket.connection+"."+secret, header.Get(agentlease.LeaseHeader))
	alpacon.mu.Lock()
	assert.True(t, alpacon.vectors[header.Get(agentlease.FingerprintHeader)], "the lease carries the vector of its connection")
	alpacon.mu.Unlock()

	socket.send("command", nil)
	assert.Contains(t, <-agent.work, "command")
	time.Sleep(3 * alpacon.grant)
	assert.True(t, grant.Live(), "the grant has to be renewed")
	assert.Same(t, socket, alpacon.current())

	alpacon.mu.Lock()
	alpacon.skipRenewal = true
	alpacon.mu.Unlock()
	select {
	case <-grant.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a renewal without an answer has to end the grant")
	}
	agent.admitted(grant)
	assert.Equal(t, []string{owner, owner}, alpacon.attempts())
}

func TestARetiredConnectionStaysSilent(t *testing.T) {
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	alpacon.halfOpen = true
	agent := startAgent(t, alpacon, path)
	first := agent.admitted(nil)
	old := agent.runtime.link
	socket := alpacon.current()

	// The path fails, and Alpacon still counts the old connection as open.
	_ = old.conn.Close()
	agent.admitted(first)
	assert.NotSame(t, socket, alpacon.current())
	doubles, _, _ := alpacon.state()
	assert.Zero(t, doubles, "one agent must not answer as two")
	require.ErrorIs(t, old.write(frame("liveness_response", liveness{}), agentlease.Now().Add(time.Second), nil), errRetired)
	require.ErrorIs(t, agent.runtime.Send(old.conn, map[string]string{"query": "pong"}), errRetired)
	for _, query := range []string{"command", "cancel"} {
		work, err := agent.runtime.Receive(t.Context(), old.conn, []byte(`{"query":"`+query+`"}`))
		assert.Nil(t, work)
		require.ErrorIs(t, err, errRetired)
	}
	assert.False(t, first.Live())
}

func TestTheOldConnectionEndsBeforeTheNextOneOpens(t *testing.T) {
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	agent := startAgent(t, alpacon, path)
	grant := agent.admitted(nil)
	old := agent.runtime.link
	agent.cancel() // from here on only this test dials
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err := agent.runtime.Dial(ctx, "", http.Header{}, func(context.Context, string, http.Header) (*websocket.Conn, error) {
		assert.True(t, old.retired())
		assert.False(t, grant.Live())
		return nil, net.ErrClosed
	})
	require.ErrorIs(t, err, net.ErrClosed)
}

// The source and a copy of its disk hold the same keys and run at once.
func TestACopyIsSeparatedFromTheSource(t *testing.T) {
	path, original := newInstallation(t)
	copied := copyInstallation(t, path)
	alpacon := newTestAlpacon(t, original)
	source := startAgent(t, alpacon, path)
	grant := source.admitted(nil)
	socket := alpacon.current()

	clone := startAgent(t, alpacon, copied)
	require.Eventually(t, func() bool {
		_, _, paths := alpacon.state()
		return len(paths) >= 3
	}, 10*time.Second, 5*time.Millisecond)
	doubles, owner, paths := alpacon.state()
	assert.Equal(t, 1, doubles)
	_, err := clone.lease.Current()
	require.ErrorIs(t, err, agentlease.ErrNoGrant, "a copy gets no authority")
	assert.Same(t, socket, alpacon.current(), "the source keeps its connection")
	assert.True(t, grant.Live())
	assert.Equal(t, original, source.keys()[1])
	assert.Equal(t, owner, source.keys()[0], "the proposed key comes first")
	assert.Equal(t, seconds(60, 120, 240), clone.waited()[:3])

	// The connection drops right after the probe. The old key is refused now, and
	// the source must not even show it before the new one.
	before := len(alpacon.attempts())
	alpacon.drop(socket)
	source.admitted(grant)
	assert.Equal(t, []string{owner}, alpacon.attempts()[before:])
	assert.Equal(t, []string{owner}, source.keys(), "the admitted key becomes the active one")

	binding, err := clone.store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	assert.Equal(t, alpacon.caseOf(binding.Candidate.PublicKey), binding.CaseID)
	for _, path := range paths {
		assert.Equal(t, claimsPath+binding.CaseID+"/status/", path)
	}
}

func TestAKeyThatWasNeverAcceptedFallsBackToTheOldOne(t *testing.T) {
	path, original := newInstallation(t)
	alpacon := newTestAlpacon(t, original)
	agent := startAgent(t, alpacon, path)
	grant := agent.admitted(nil)
	socket := alpacon.current()
	reply := alpacon.probeIncumbent(socket, uuid.NewString())
	require.NotNil(t, reply, "the incumbent has to answer")
	proposed, err := recode(reply["claim_public_key"].(string), base64.StdEncoding, base64.RawURLEncoding)
	require.NoError(t, err)

	again := alpacon.probeIncumbent(socket, uuid.NewString())
	assert.Equal(t, reply["claim_public_key"], again["claim_public_key"], "concurrent probes share the proposal")

	// The probe came to nothing, so the server still wants the old key.
	alpacon.drop(socket)
	agent.admitted(grant)
	assert.Equal(t, []string{original, proposed, original}, alpacon.attempts())
	assert.Equal(t, []string{original}, agent.keys())
	assert.Empty(t, agent.failures(), "the second key follows at once")
}

func TestARestartNeverAnswersAsTwoMachines(t *testing.T) {
	path, original := newInstallation(t)
	alpacon := newTestAlpacon(t, original)
	alpacon.halfOpen = true // the server learns nothing about the end of the old process
	agent := startAgent(t, alpacon, path)
	for range 3 {
		grant := agent.admitted(nil)
		_, err := identity.OpenAt(t.Context(), path)
		require.Error(t, err, "a second process must not start on the same store")
		require.NotNil(t, alpacon.probeIncumbent(alpacon.current(), uuid.NewString()))
		agent.stop()
		assert.False(t, grant.Live())
		assert.Nil(t, alpacon.probeIncumbent(alpacon.current(), uuid.NewString()), "a stopped agent answered")
		agent = startAgent(t, alpacon, path)
	}
	agent.admitted(nil)
	doubles, _, _ := alpacon.state()
	assert.Zero(t, doubles)
	assert.Equal(t, []string{original}, agent.keys())
}

func TestStopEndsAConnectionInProgress(t *testing.T) {
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	agent := startAgent(t, alpacon, path)
	agent.admitted(nil)
	agent.runtime.Stop()
	attempts := len(alpacon.attempts())
	time.Sleep(50 * time.Millisecond)
	assert.Len(t, alpacon.attempts(), attempts, "a stopped agent must not connect again")
	assert.False(t, agent.runtime.setCurrent(newLink(nil)))
}

func TestAProbeWithoutASavedKeyGetsNoAnswer(t *testing.T) {
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	alpacon.patience = 300 * time.Millisecond
	agent := startAgent(t, alpacon, path)
	agent.admitted(nil)
	require.NoError(t, agent.store.Close())
	assert.Nil(t, alpacon.probeIncumbent(alpacon.current(), uuid.NewString()))
}

func TestAProbeForAnotherConnectionGetsNoAnswer(t *testing.T) {
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	alpacon.patience = 300 * time.Millisecond
	agent := startAgent(t, alpacon, path)
	grant := agent.admitted(nil)
	socket := alpacon.current()
	for _, data := range []map[string]any{
		{"probe_id": uuid.NewString(), "connection_id": uuid.NewString(), "host_generation": "7"},
		{"probe_id": uuid.NewString(), "connection_id": socket.connection, "host_generation": "8"},
		{"probe_id": uuid.NewString(), "connection_id": socket.connection},
		{"connection_id": socket.connection, "host_generation": "7"},
	} {
		assert.Nil(t, alpacon.ask(socket, "identity.liveness_challenge", data))
	}
	assert.Nil(t, alpacon.ask(socket, "identity.overlap_challenge", map[string]any{"probe_id": uuid.NewString()}))
	assert.True(t, grant.Live())
	assert.Equal(t, []string{owner}, agent.keys(), "a refused probe must not add a key")
}

func TestRefusalsAreFollowed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		refusal testRefusal
		waits   []time.Duration
		failed  bool
	}{
		{"wait before the upgrade", testRefusal{status: 503, code: "identity_authority_unavailable", retryAfter: retryAfter(60)}, seconds(66), false},
		{"shortest wait", testRefusal{status: 503, code: "identity_authority_unavailable", retryAfter: retryAfter(5)}, seconds(5.5), false},
		{"wait out of range", testRefusal{status: 503, code: "identity_authority_unavailable", retryAfter: retryAfter(3600)}, seconds(132), false},
		{"unreadable wait", testRefusal{status: 503, code: "identity_authority_unavailable", retryAfter: "soon"}, seconds(132), false},
		{"primary wait", testRefusal{status: 409, code: "identity_wait", seconds: 45}, seconds(49.5), false},
		{"longest primary wait", testRefusal{status: 409, code: "identity_wait", seconds: 120}, seconds(132), false},
		{"primary wait out of range", testRefusal{status: 409, code: "identity_wait", seconds: 121}, seconds(132), false},
		{"primary wait without seconds", testRefusal{status: 409, code: "identity_wait"}, seconds(132), false},
		{"unavailable", testRefusal{status: 503, code: "identity_authority_unavailable"}, nil, true},
		{"credential refused", testRefusal{status: 401}, nil, true},
		{"unknown conflict", testRefusal{status: 409, code: "something_new"}, nil, true},
		{"unknown refusal", testRefusal{status: 403, code: "something_new"}, nil, true},
		{"invalid request", testRefusal{status: 400, code: "clone_invalid_request"}, nil, true},
		{"identity wait", testRefusal{closeCode: 4410, closeText: "identity_wait 45"}, seconds(49.5), false},
		{"identity wait without seconds", testRefusal{closeCode: 4410}, seconds(132), false},
		{"identity wait below the range", testRefusal{closeCode: 4410, closeText: "identity_wait 4"}, seconds(132), false},
		{"identity wait not canonical", testRefusal{closeCode: 4410, closeText: "identity_wait 045"}, seconds(132), false},
		{"authority lost", testRefusal{closeCode: 1013, closeText: "identity_authority_unavailable"}, nil, true},
		{"unknown close", testRefusal{closeCode: 4499}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, owner := newInstallation(t)
			alpacon := newTestAlpacon(t, owner)
			alpacon.setRefusals(&tc.refusal)
			agent := startAgent(t, alpacon, path)
			agent.admitted(nil)
			assert.Equal(t, tc.waits, agent.waited())
			assert.Equal(t, tc.failed, len(agent.failures()) == 1, "%v", agent.failures())
			assert.Equal(t, []string{owner, owner}, alpacon.attempts(), "each attempt carries its own proof")
		})
	}
}

// The agent slows down to one attempt an hour while its credential is refused. A
// proof is good for one attempt, so its refusal says nothing about the credential.
func TestARefusedProofIsNotARefusedCredential(t *testing.T) {
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	spent := &testRefusal{status: 401, code: "invalid_agent_credential"}
	alpacon.setRefusals(spent, spent, &testRefusal{status: 401})
	agent := startAgent(t, alpacon, path)
	agent.admitted(nil)
	require.Len(t, agent.failures(), 3)
	for _, err := range agent.failures() {
		_, counted := errors.AsType[*runner.HandshakeError](err)
		assert.False(t, counted, "%v", err)
		assert.ErrorContains(t, err, "HTTP 401")
	}

}

func TestOnlyTheCredentialItselfSlowsTheAgentDown(t *testing.T) {
	path, _ := newInstallation(t)
	noKey := &testRefusal{status: 403, code: "agent_lease_required"}
	for name, tc := range map[string]struct {
		challenge, connect *testRefusal
		counted            bool
	}{
		"credential refused":                 {challenge: &testRefusal{status: 401, code: "auth_authentication_failed"}, counted: true},
		"credential forbidden":               {challenge: &testRefusal{status: 403, code: "auth_permission_denied"}, counted: true},
		"no identity route":                  {challenge: &testRefusal{status: 404, code: "api_not_found"}},
		"no key accepted for the challenge":  {challenge: noKey},
		"no key accepted for the connection": {connect: noKey},
		"no such connection route":           {connect: &testRefusal{status: 404}},
		"another refusal of the connection":  {connect: &testRefusal{status: 403, code: "something_new"}},
		"identity unavailable":               {challenge: &testRefusal{status: 503}},
	} {
		t.Run(name, func(t *testing.T) {
			alpacon := newTestAlpacon(t, "")
			alpacon.challengeRefusal = tc.challenge
			alpacon.refuse = func(string) *testRefusal { return tc.connect }
			agent := startAgent(t, alpacon, copyInstallation(t, path))
			require.Eventually(t, func() bool { return len(agent.failures()) >= 2 }, 5*time.Second, time.Millisecond)
			for _, err := range agent.failures()[:2] {
				_, counted := errors.AsType[*runner.HandshakeError](err)
				assert.Equal(t, tc.counted, counted, "%v", err)
			}
		})
	}
}

func TestAClaimSurvivesAWait(t *testing.T) {
	path, owner := newInstallation(t)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	candidate, err := store.ProposeCandidate(t.Context(), testServer, uuid.NewString())
	require.NoError(t, err)
	claim := &testClaim{id: uuid.NewString(), state: "pending", refusals: []testRefusal{
		{status: 409, code: "identity_wait", seconds: 100}, {status: 409, code: "identity_wait", seconds: 5}, {status: 503}, {status: 401},
	}}
	require.NoError(t, store.SetCase(t.Context(), testServer, claim.id))
	require.NoError(t, store.Close())
	alpacon := newTestAlpacon(t, owner)
	alpacon.claims[candidate.PublicKey] = claim
	agent := startAgent(t, alpacon, path)
	require.Eventually(t, func() bool { return len(agent.waited()) >= 5 }, 5*time.Second, time.Millisecond)
	assert.Equal(t, seconds(110, 120, 240, 480, 900), agent.waited()[:5], "the longer of the interval and the wait")
	binding, err := agent.store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	assert.Equal(t, claim.id, binding.CaseID)
	require.NotNil(t, binding.Candidate)
	assert.Equal(t, candidate.PublicKey, binding.Candidate.PublicKey)
	assert.Empty(t, alpacon.attempts())
}

// An unknown claim is not a refused credential either.
func TestAMissingClaimIsNotARefusedCredential(t *testing.T) {
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	alpacon.setRefusals(&testRefusal{status: 409, code: "agent_identity_unbound"})
	agent := startAgent(t, alpacon, path)
	agent.admitted(nil)
	require.Len(t, agent.failures(), 1)
	_, counted := errors.AsType[*runner.HandshakeError](agent.failures()[0])
	assert.False(t, counted)
}

func TestEndedIdentitiesStopReconnecting(t *testing.T) {
	for name, refusal := range map[string]testRefusal{
		"blocked before the upgrade": {status: 403, code: "agent_clone_blocked"},
		"retired before the upgrade": {status: 403, code: "agent_identity_retired"},
		"blocked close":              {closeCode: 4413, closeText: "clone_blocked"},
		"retired close":              {closeCode: 4414, closeText: "identity_retired"},
	} {
		t.Run(name, func(t *testing.T) {
			path, owner := newInstallation(t)
			alpacon := newTestAlpacon(t, owner)
			alpacon.setRefusals(&refusal)
			agent := startAgent(t, alpacon, path)
			require.Eventually(t, func() bool { return len(alpacon.attempts()) == 1 }, 5*time.Second, time.Millisecond)
			time.Sleep(100 * time.Millisecond)
			assert.Len(t, alpacon.attempts(), 1)
			assert.Empty(t, agent.failures())
		})
	}
}

func TestAnEndedIdentityWithoutAClaimStops(t *testing.T) {
	path, owner := newInstallation(t)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	_, err = store.ProposeCandidate(t.Context(), testServer, uuid.NewString())
	require.NoError(t, err)
	require.NoError(t, store.Close())
	alpacon := newTestAlpacon(t, owner)
	alpacon.setRefusals(&testRefusal{closeCode: 4414, closeText: "identity_retired"})
	agent := startAgent(t, alpacon, path)
	require.Eventually(t, func() bool { return len(agent.waited()) == 1 }, 5*time.Second, time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	assert.Len(t, alpacon.attempts(), 1)
	assert.Empty(t, agent.failures())
}

// Only Alpacon knows that there is no claim. A proxy in front of it can answer 404
// for a while too.
func TestAnotherNotFoundIsNotAnAnswerAboutTheClaim(t *testing.T) {
	proxy := []testRefusal{{status: 404}, {status: 404, code: "something_else"}}
	t.Run("a saved claim", func(t *testing.T) {
		claim := uuid.NewString()
		path, owner, candidate := claimedInstallation(t, claim)
		alpacon := newTestAlpacon(t, owner)
		alpacon.claims[candidate] = &testClaim{id: claim, state: "pending", refusals: proxy}
		agent := startAgent(t, alpacon, path)
		require.Eventually(t, func() bool { return len(agent.waited()) >= 4 || len(alpacon.attempts()) > 0 }, 5*time.Second, time.Millisecond)
		assert.Empty(t, alpacon.attempts(), "the agent gave up its claim")
		assert.Equal(t, seconds(60, 120, 240, 480), agent.waited()[:min(4, len(agent.waited()))])
		binding, err := agent.store.Binding(t.Context(), testServer)
		require.NoError(t, err)
		assert.Equal(t, claim, binding.CaseID)
	})
	t.Run("an ended identity", func(t *testing.T) {
		path, owner := newInstallation(t)
		store, err := identity.OpenAt(t.Context(), path)
		require.NoError(t, err)
		candidate, err := store.ProposeCandidate(t.Context(), testServer, uuid.NewString())
		require.NoError(t, err)
		require.NoError(t, store.Close())
		alpacon := newTestAlpacon(t, owner)
		alpacon.setRefusals(&testRefusal{closeCode: 4414, closeText: "identity_retired"})
		alpacon.claims[candidate.PublicKey] = &testClaim{id: uuid.NewString(), state: "ready", target: testTarget, refusals: proxy}
		agent := startAgent(t, alpacon, path)
		require.Eventually(t, func() bool { return len(agent.handoffs()) == 1 }, 5*time.Second, time.Millisecond, "the agent stopped for good")
	})
}

func TestPendingRefusalsWaitOnTheClaim(t *testing.T) {
	for name, refusal := range map[string]testRefusal{
		"pending before the upgrade": {status: 409, code: "agent_clone_pending"},
		"unbound before the upgrade": {status: 409, code: "agent_identity_unbound"},
		"unbound close":              {closeCode: 4415, closeText: "identity_unbound"},
		"pending without an ID":      {closeCode: 4409, closeText: "clone_pending"},
	} {
		t.Run(name, func(t *testing.T) {
			path, owner := newInstallation(t)
			alpacon := newTestAlpacon(t, owner)
			alpacon.setRefusals(&refusal)
			alpacon.claims[owner] = &testClaim{id: uuid.NewString(), state: "pending"}
			agent := startAgent(t, alpacon, path)
			require.Eventually(t, func() bool { return len(agent.waited()) >= 7 }, 5*time.Second, time.Millisecond)
			assert.Equal(t, seconds(60, 120, 240, 480, 900, 900, 900), agent.waited()[:7])
			assert.Len(t, alpacon.attempts(), 1, "a pending claim opens no connection")
			alpacon.mu.Lock()
			defer alpacon.mu.Unlock()
			assert.Equal(t, claimsPath+"status/", alpacon.statusPath[0])
			assert.Equal(t, claimsPath+alpacon.claims[owner].id+"/status/", alpacon.statusPath[1], "the discovered ID is saved")
		})
	}
}

func TestPollJitterStaysWithinAFifth(t *testing.T) {
	for random, want := range map[float64]time.Duration{0: 48 * time.Second, 1: 72 * time.Second} {
		path, owner := newInstallation(t)
		store, err := identity.OpenAt(t.Context(), path)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, store.Close()) })
		alpacon := newTestAlpacon(t, owner)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var waits []time.Duration
		runtime := New(Config{Store: store, Client: &http.Client{}, ServerURL: alpacon.url, ServerID: testServer})
		runtime.random = func() float64 { return random }
		runtime.sleep = func(ctx context.Context, d time.Duration) error {
			waits = append(waits, d)
			cancel()
			return ctx.Err()
		}
		require.ErrorIs(t, runtime.waitForClaim(ctx, true), context.Canceled)
		assert.Equal(t, []time.Duration{want}, waits)
		assert.GreaterOrEqual(t, runtime.later(5*time.Second), 5*time.Second, "a wait is never cut short")
	}
}

func TestARestartedCopyAsksForItsClaimFirst(t *testing.T) {
	path, owner := newInstallation(t)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	candidate, err := store.ProposeCandidate(t.Context(), testServer, uuid.NewString())
	require.NoError(t, err)
	require.NoError(t, store.Close())
	alpacon := newTestAlpacon(t, owner)
	alpacon.claims[candidate.PublicKey] = &testClaim{id: uuid.NewString(), state: "blocked"}
	agent := startAgent(t, alpacon, path)
	require.Eventually(t, func() bool { return len(agent.waited()) >= 2 }, 5*time.Second, time.Millisecond)
	assert.Empty(t, alpacon.attempts(), "the close that named the claim was lost, but the claim still holds")
	assert.Equal(t, seconds(60, 120), agent.waited()[:2], "the first question goes out at once")
	agent.stop()

	alpacon.mu.Lock()
	delete(alpacon.claims, candidate.PublicKey)
	alpacon.mu.Unlock()
	agent = startAgent(t, alpacon, path)
	agent.admitted(nil)
	assert.Empty(t, agent.waited(), "an agent without a claim connects at once")
}

// claimedInstallation has a candidate key and knows its claim.
func claimedInstallation(t *testing.T, claim string) (path, owner, candidate string) {
	t.Helper()
	path, owner = newInstallation(t)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	key, err := store.ProposeCandidate(t.Context(), testServer, uuid.NewString())
	require.NoError(t, err)
	require.NoError(t, store.SetCase(t.Context(), testServer, claim))
	require.NoError(t, store.Close())
	return path, owner, key.PublicKey
}

func TestAnAmbiguousClaimGetsANewKey(t *testing.T) {
	claim := uuid.NewString()
	path, owner, candidate := claimedInstallation(t, claim)
	alpacon := newTestAlpacon(t, owner)
	alpacon.claims[candidate] = &testClaim{id: claim, state: "pending", conflict: true}
	agent := startAgent(t, alpacon, path)
	agent.admitted(nil)
	assert.Equal(t, seconds(60, 120, 132), agent.waited(), "one conflict can still pass")
	binding, err := agent.store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	assert.Nil(t, binding.Candidate)
}

func TestAPassingConflictKeepsTheClaim(t *testing.T) {
	conflict := testRefusal{status: 409, code: "clone_identity_changed"}
	for name, state := range map[string]string{"pending": "pending", "ready": "ready"} {
		t.Run(name, func(t *testing.T) {
			claim := uuid.NewString()
			path, owner, candidate := claimedInstallation(t, claim)
			alpacon := newTestAlpacon(t, owner)
			refusals := []testRefusal{conflict, conflict, {}, conflict, conflict, {}}
			if state == "ready" { // the activation after the first answer meets a conflict too
				refusals = []testRefusal{{}, conflict, conflict, conflict, conflict, conflict}
			}
			alpacon.claims[candidate] = &testClaim{id: claim, state: state, target: testTarget, refusals: refusals}
			agent := startAgent(t, alpacon, path)
			if state == "ready" {
				require.Eventually(t, func() bool { return len(agent.waited()) >= 2 }, 5*time.Second, time.Millisecond)
				agent.stop()
				agent = startAgent(t, alpacon, path)
				require.Eventually(t, func() bool { return len(agent.handoffs()) == 1 }, 5*time.Second, time.Millisecond)
				return
			}
			require.Eventually(t, func() bool { return len(agent.waited()) >= 7 }, 5*time.Second, time.Millisecond)
			binding, err := agent.store.Binding(t.Context(), testServer)
			require.NoError(t, err)
			require.NotNil(t, binding.Candidate)
			assert.Equal(t, candidate, binding.Candidate.PublicKey)
			assert.Equal(t, claim, binding.CaseID)
			assert.Empty(t, alpacon.attempts())
		})
	}
}

// Conflicts from before the approval say nothing about the approved key.
func TestAnApprovedClaimKeepsItsKey(t *testing.T) {
	conflict := testRefusal{status: 409, code: "clone_identity_changed"}
	claim := uuid.NewString()
	path, owner, candidate := claimedInstallation(t, claim)
	alpacon := newTestAlpacon(t, owner)
	alpacon.claims[candidate] = &testClaim{
		id: claim, state: "ready", target: testTarget, refusals: []testRefusal{conflict, conflict, {}, conflict},
	}
	agent := startAgent(t, alpacon, path)
	require.Eventually(t, func() bool { return len(agent.handoffs()) == 1 || len(alpacon.attempts()) > 0 }, 5*time.Second, time.Millisecond)
	assert.Empty(t, alpacon.attempts(), "the agent gave up the approved key")
	require.Len(t, agent.handoffs(), 1)
	assert.Equal(t, testTarget, agent.handoffs()[0].ServerID)
}

func TestAFullListOfProposalsEndsWithTheNextAdmission(t *testing.T) {
	path, owner := newInstallation(t)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	for range 16 {
		_, _, err := store.ProposeIncumbent(t.Context(), testServer, uuid.NewString(), true)
		require.NoError(t, err)
	}
	_, _, err = store.ProposeIncumbent(t.Context(), testServer, uuid.NewString(), true)
	assert.ErrorIs(t, err, identity.ErrTooManyProposals)
	require.NoError(t, store.Close())
	alpacon := newTestAlpacon(t, owner)
	agent := startAgent(t, alpacon, path, func(r *Runtime) { r.probeWindow = time.Millisecond })
	first := agent.admitted(nil)
	require.Len(t, agent.keys(), 1)

	// The server never pins what it hears here, so the list grows with each probe.
	socket := alpacon.current()
	seen := map[string]bool{}
	for grant := first; grant.Live(); {
		if reply := alpacon.probeIncumbent(socket, uuid.NewString()); reply != nil {
			key := reply["claim_public_key"].(string)
			assert.False(t, seen[key], "a proposal was used for two probes")
			seen[key] = true
		}
		time.Sleep(2 * time.Millisecond) // the next probe is a later one
	}
	assert.Len(t, seen, 16, "every probe got an answer before the connection was replaced")
	agent.admitted(first)
	assert.Equal(t, []string{owner}, agent.keys())
	assert.Empty(t, agent.failures())
	reply := alpacon.probeIncumbent(alpacon.current(), uuid.NewString())
	require.NotNil(t, reply)
	assert.False(t, seen[reply["claim_public_key"].(string)])
}

func TestAnApprovedClaimIsActivatedOnce(t *testing.T) {
	for name, target := range map[string]string{"new server": testTarget, "replacement": testServer} {
		t.Run(name, func(t *testing.T) {
			path, owner := newInstallation(t)
			copied := copyInstallation(t, path)
			alpacon := newTestAlpacon(t, owner)
			source := startAgent(t, alpacon, path)
			source.admitted(nil)
			clone := startAgent(t, alpacon, copied)
			require.Eventually(t, func() bool { return len(clone.waited()) >= 2 }, 5*time.Second, time.Millisecond)

			binding, err := clone.store.Binding(t.Context(), testServer)
			require.NoError(t, err)
			alpacon.mu.Lock()
			claim := alpacon.claims[binding.Candidate.PublicKey]
			claim.state, claim.target, claim.loseReply = "ready", target, true
			alpacon.mu.Unlock()
			require.Eventually(t, func() bool { return len(clone.handoffs()) > 0 }, 5*time.Second, time.Millisecond)
			time.Sleep(50 * time.Millisecond)
			alpacon.mu.Lock()
			assert.Len(t, claim.secrets, 2)
			assert.True(t, claim.secrets[0] == claim.secrets[1], "a repeated activation sends the same secret")
			assert.True(t, slices.Equal(clone.handoffs(), []identity.Handoff{{ServerURL: alpacon.url, SourceID: testServer, ServerID: target, Secret: claim.secrets[0]}}))
			alpacon.mu.Unlock()

			pending, found, err := clone.store.PendingHandoff(t.Context(), testServer)
			require.NoError(t, err)
			assert.True(t, found, "a crash before the configuration is written must not lose the handoff")
			assert.Equal(t, target, pending.ServerID)
			assert.Equal(t, alpacon.url, pending.ServerURL)
			next, err := clone.store.Binding(t.Context(), target)
			require.NoError(t, err)
			require.Len(t, next.Keys, 1)
			assert.Equal(t, binding.Candidate.PublicKey, next.Keys[0].PublicKey)
		})
	}
}

func TestADroppedOverlapAnswerIsLookedUp(t *testing.T) {
	path, owner := newInstallation(t)
	copied := copyInstallation(t, path)
	alpacon := newTestAlpacon(t, owner)
	startAgent(t, alpacon, path).admitted(nil)
	clone := startAgent(t, alpacon, copied)
	require.Eventually(t, func() bool { return len(clone.waited()) >= 1 }, 5*time.Second, time.Millisecond)
	binding, err := clone.store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	require.NotNil(t, binding.Candidate)
	clone.stop()

	// Forget the ID, as if the close that carried it had been lost.
	store, err := identity.OpenAt(t.Context(), copied)
	require.NoError(t, err)
	require.NoError(t, store.SetCase(t.Context(), testServer, ""))
	require.NoError(t, store.Close())
	attempts := len(alpacon.attempts())
	clone = startAgent(t, alpacon, copied)
	require.Eventually(t, func() bool {
		found, err := clone.store.Binding(t.Context(), testServer)
		return err == nil && found.CaseID == binding.CaseID
	}, 5*time.Second, time.Millisecond)
	assert.Len(t, alpacon.attempts(), attempts)
	doubles, _, _ := alpacon.state()
	assert.Equal(t, 1, doubles)
}

func TestBadAdmissionsAreRefused(t *testing.T) {
	path, _ := newInstallation(t)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	binding, err := store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	valid := func() members {
		return members{
			"server_id": quoted(testServer), "host_generation": quoted("1"), "connection_id": quoted(uuid.NewString()),
			"connection_secret": quoted(random32(base64.StdEncoding)), "grant_ms": []byte("45000"),
		}
	}
	lease := &agentlease.Lease{}
	lease.Protect()
	runtime := New(Config{Store: store, Lease: lease, ServerID: testServer})
	admit := func(data members, sent agentlease.Instant) error {
		return runtime.admit(t.Context(), newLink(nil), binding.Keys[0], "", data, sent)
	}
	now := agentlease.Now()
	other := valid()
	other["server_id"] = quoted(testTarget)
	require.Error(t, admit(other, now), "a grant for another server")
	require.Error(t, admit(valid(), now.Add(-admissionLimit)), "a grant after ten seconds")
	short := valid()
	short["grant_ms"] = []byte("1000")
	require.Error(t, admit(short, now.Add(-2*time.Second)), "a grant that ended on the way")
	_, err = lease.Current()
	require.ErrorIs(t, err, agentlease.ErrNoGrant)
}

func quoted(value string) []byte { return []byte(`"` + value + `"`) }

func TestIdentityRequestsStayOnTheServer(t *testing.T) {
	path, owner := newInstallation(t)
	hit := make(chan struct{}, 1)
	other := newTestAlpacon(t, owner)
	other.refuse = func(string) *testRefusal { hit <- struct{}{}; return nil }
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	redirect := newRedirect(t, other.url)
	runtime := New(Config{Store: store, Lease: &agentlease.Lease{}, Client: &http.Client{}, ServerURL: redirect, ServerID: testServer, Authorization: testBearer})
	_, err = runtime.Dial(t.Context(), "ws://unused", http.Header{}, func(context.Context, string, http.Header) (*websocket.Conn, error) {
		t.Error("dialled without a challenge")
		return nil, nil
	})
	require.ErrorContains(t, err, "HTTP 307")
	assert.Empty(t, other.challenges)
	assert.NotContains(t, err.Error(), testBearer)
}

// serveClient runs the daemon's client over a link to alpacon until the test ends.
func serveClient(t *testing.T, alpacon *testAlpacon, path string, handle func(message []byte) bool) (*runner.WebsocketClient, *agentlease.Lease, func()) {
	t.Helper()
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	previous := config.GlobalSettings
	t.Cleanup(func() { config.GlobalSettings = previous })
	config.GlobalSettings = config.Settings{
		ServerURL: alpacon.url, WSPath: "ws" + strings.TrimPrefix(alpacon.url, "http") + connectPath, ID: testServer, Key: testKey,
	}
	lease := &agentlease.Lease{}
	lease.Protect()
	client := runner.NewWebsocketClient(nil, nil, nil)
	client.SetPrimaryLink(New(Config{
		Store: store, Lease: lease, Client: &http.Client{}, ServerURL: alpacon.url, ServerID: testServer, Authorization: testBearer,
		Fingerprint: func(context.Context, []byte, bool) (identity.Fingerprint, error) {
			return identity.Fingerprint{Version: 1, Platform: "linux"}, nil
		},
	}))
	admitted := make(chan struct{}, 8)
	client.SetOnAuthenticated(func() { admitted <- struct{}{} })
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		client.Serve(ctx, handle)
	}()
	stop := func() {
		cancel()
		client.Close()
		<-ended
	}
	t.Cleanup(stop)
	select {
	case <-admitted:
	case <-time.After(5 * time.Second):
		t.Fatal("the client was not admitted")
	}
	return client, lease, stop
}

// The daemon's client has to work the same over the link as without it.
func TestTheWebsocketClientRunsOverTheLink(t *testing.T) {
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	work := make(chan string, 1)
	client, lease, stop := serveClient(t, alpacon, path, func(message []byte) bool { work <- string(message); return false })
	socket := alpacon.current()
	require.NotNil(t, alpacon.probeIncumbent(socket, uuid.NewString()))
	large := strings.Repeat("x", 2*maxFrameSize)
	socket.send("command", map[string]any{"line": large})
	assert.Contains(t, <-work, large, "the small limit is for the admission only")
	require.NoError(t, client.WriteJSON(map[string]any{"query": "pong", "data": map[string]any{}}))
	assert.Equal(t, "pong", (<-socket.replies)["query"])

	stop()
	_, err := lease.Current()
	require.ErrorIs(t, err, agentlease.ErrNoGrant)
	require.Error(t, client.WriteJSON("late"))
	assert.Len(t, alpacon.attempts(), 1)
}

func TestSlowWorkDoesNotDelayIdentityMessages(t *testing.T) {
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	alpacon.grant = 2 * time.Second // renewed after one
	release := make(chan struct{})
	work := make(chan string, 100)
	_, lease, _ := serveClient(t, alpacon, path, func(message []byte) bool {
		work <- string(message)
		<-release
		return false
	})
	resume := sync.OnceFunc(func() { close(release) })
	t.Cleanup(resume)
	grant, err := lease.Current()
	require.NoError(t, err)
	socket := alpacon.current()
	for i := range 20 {
		socket.send("command", map[string]any{"number": i})
	}
	<-work
	require.NotNil(t, alpacon.probeIncumbent(socket, uuid.NewString()))
	time.Sleep(3 * time.Second)
	assert.True(t, grant.Live(), "the grant ran out behind a command")
	assert.Len(t, alpacon.attempts(), 1)
	assert.Empty(t, work, "commands run one after another")
	resume()
	for i := 1; i < 20; i++ {
		assert.JSONEq(t, fmt.Sprintf(`{"query":"command","data":{"number":%d}}`, i), <-work)
	}
}

func TestACloseAfterTheAdmissionIsFollowed(t *testing.T) {
	for name, tc := range map[string]struct {
		code  int
		text  string
		waits []time.Duration
		stops bool
	}{
		"wait":          {closeIdentityWait, "identity_wait 45", seconds(49.5), false},
		"clone pending": {closeClonePending, "", seconds(60), false},
		"unbound":       {closeIdentityUnbound, "", seconds(60), false},
		"retired":       {closeIdentityRetired, "identity_retired", nil, true},
		"blocked":       {closeCloneBlocked, "clone_blocked", nil, true},
		"ordinary":      {websocket.CloseTryAgainLater, "identity_authority_unavailable", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			path, owner := newInstallation(t)
			alpacon := newTestAlpacon(t, owner)
			agent := startAgent(t, alpacon, path)
			grant := agent.admitted(nil)
			socket := alpacon.current()
			require.NoError(t, socket.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(tc.code, tc.text), time.Now().Add(time.Second)))
			if tc.stops {
				<-grant.Done()
				time.Sleep(100 * time.Millisecond)
				assert.Len(t, alpacon.attempts(), 1)
			} else {
				agent.admitted(grant)
				assert.Len(t, alpacon.attempts(), 2)
			}
			assert.Equal(t, tc.waits, agent.waited())
		})
	}
}

// A write that hangs must not keep what was opened under the grant alive.
func TestAStuckWriteEndsWithTheGrant(t *testing.T) {
	const left = time.Second
	for name, shortened := range map[string]bool{"first grant": false, "shorter renewal": true} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				<-t.Context().Done() // reads nothing
			}))
			t.Cleanup(server.Close)
			conn, _, err := websocket.DefaultDialer.DialContext(t.Context(), "ws"+strings.TrimPrefix(server.URL, "http"), nil)
			require.NoError(t, err)
			issued := left
			if shortened {
				issued = 45 * time.Second
			}
			lease, current, sent := &agentlease.Lease{}, newLink(conn), agentlease.Now()
			t.Cleanup(func() { current.retire(false) })
			message := admitted{connection: uuid.NewString(), generation: "7"}
			var grant *agentlease.Grant
			require.True(t, current.admit(message, sent.Add(issued), func() *agentlease.Grant {
				grant = lease.Install("", "", "1", sent.Add(issued))
				return grant
			}))
			written := make(chan error, 1)
			go func() {
				written <- current.write(strings.Repeat("x", 64<<20), agentlease.Now().Add(writeLimit), nil)
			}()
			time.Sleep(100 * time.Millisecond)
			if shortened {
				request := &pendingRenewal{nonce: random32(base64.StdEncoding), sent: sent, expires: sent.Add(admissionLimit), accepted: make(chan time.Duration, 1)}
				current.renewing.Lock()
				current.pending = request
				current.renewing.Unlock()
				raw, err := json.Marshal(map[string]any{
					"connection_id": message.connection, "host_generation": message.generation, "nonce": request.nonce, "grant_ms": left.Milliseconds(),
				})
				require.NoError(t, err)
				data, err := parseMembers(raw)
				require.NoError(t, err)
				require.NoError(t, current.renewed(data))
				require.Equal(t, left, <-request.accepted)
			}
			select {
			case <-grant.Done():
				assert.True(t, sent.Add(left).Passed(), "the grant ended early")
			case <-time.After(3 * left):
				t.Error("the children of the grant are still open")
				current.retire(false)
			}
			require.Error(t, <-written)
		})
	}
}
