package primary

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fingerprint(firmware, osInstall byte) identity.Fingerprint {
	return identity.Fingerprint{Version: 1, Platform: "linux", Firmware: hostID(firmware), OSInstall: hostID(osInstall)}
}

func onHost(host identity.Fingerprint) func(*Runtime) {
	return func(r *Runtime) {
		r.config.Fingerprint = func(context.Context, []byte, bool) (identity.Fingerprint, error) { return host, nil }
	}
}

func bindingOf(t *testing.T, agent *testAgent) identity.Binding {
	t.Helper()
	binding, err := agent.store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	return binding
}

// A disk that was copied before the first connection must not take the server.
func TestACopyThatStartsFirstNeverTakesARegistration(t *testing.T) {
	for name, tc := range map[string]struct {
		host  identity.Fingerprint
		final bool // whether the agent gives up
	}{
		"another machine":         {fingerprint(2, 2), true},
		"an image of the machine": {fingerprint(2, 1), true},
		"another container":       {fingerprint(1, 2), false},
		"a copy of the container": {fingerprint(1, 1), false},
		"no identifiers":          {identity.Fingerprint{Version: 1, Platform: "linux"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			path, owner := newInstallation(t)
			copied := copyInstallation(t, path)
			alpacon := newTestAlpacon(t, owner)
			clone := startAgent(t, alpacon, copied, onHost(tc.host))
			require.Eventually(t, func() bool {
				alpacon.mu.Lock()
				defer alpacon.mu.Unlock()
				return len(alpacon.challenges) > 0
			}, 5*time.Second, time.Millisecond)
			time.Sleep(100 * time.Millisecond)
			assert.Empty(t, alpacon.attempts(), "a copy connected with the registration")
			_, err := clone.lease.Current()
			require.ErrorIs(t, err, agentlease.ErrNoGrant)
			assert.Equal(t, tc.final, len(clone.failures()) == 0, "%v", clone.failures())
			for _, err := range clone.failures() {
				require.ErrorIs(t, err, errUnclearHost)
			}
			assert.NotNil(t, bindingOf(t, clone).RegisteredOn, "only an admission ends the registration")

			startAgent(t, alpacon, path).admitted(nil)
			assert.Equal(t, []string{owner}, alpacon.attempts())
		})
	}
}

// Giving up a registration does not let another host connect with it.
func TestAGivenUpRegistrationStaysOnItsHost(t *testing.T) {
	path, owner := newInstallation(t)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	require.NoError(t, store.FinishRegistration(t.Context(), testServer))
	require.NoError(t, store.Close())
	alpacon := newTestAlpacon(t, owner)
	for range 2 {
		clone := startAgent(t, alpacon, path, onHost(fingerprint(2, 1)))
		time.Sleep(200 * time.Millisecond)
		assert.Empty(t, alpacon.attempts(), "another host connected with the registration")
		clone.stop()
	}
	agent := startAgent(t, alpacon, path)
	agent.admitted(nil)
	require.Eventually(t, func() bool { return bindingOf(t, agent).RegisteredOn == nil }, 5*time.Second, time.Millisecond)
}

// bareHost has neither a firmware nor a cloud ID.
func bareHost(evidence identity.Evidence) identity.Fingerprint {
	return identity.Fingerprint{Version: 1, Platform: "linux", OSInstall: hostID(1), Evidence: evidence}
}

func onTestHost(t *testing.T, host identity.Fingerprint) {
	t.Helper()
	previous := testHost
	t.Cleanup(func() { testHost = previous })
	testHost = host
}

var (
	firstBoot = identity.Evidence{BootID: "boot-1"}
	cardA     = identity.Evidence{BootID: "boot-1", Global: []string{"dc:a6:32:00:00:01"}}
	cardB     = identity.Evidence{BootID: "boot-2", Global: []string{"dc:a6:32:00:00:02"}}
	rebootedA = identity.Evidence{BootID: "boot-3", Global: []string{"dc:a6:32:00:00:01"}}
)

func TestAHostWithoutAFirmwareIDConnects(t *testing.T) {
	for name, tc := range map[string]struct{ registered, connects identity.Evidence }{
		"in the same boot without an address": {firstBoot, firstBoot},
		"after a restart of the host":         {cardA, rebootedA},
	} {
		t.Run(name, func(t *testing.T) {
			onTestHost(t, bareHost(tc.registered))
			path, owner := newInstallation(t)
			startAgent(t, newTestAlpacon(t, owner), path, onHost(bareHost(tc.connects))).admitted(nil)
		})
	}
}

func TestACopyWithoutAFirmwareIDNeverConnects(t *testing.T) {
	for name, evidence := range map[string]identity.Evidence{"another host": cardB, "the same host": cardA, "the next boot": rebootedA} {
		t.Run(name, func(t *testing.T) {
			onTestHost(t, bareHost(cardA))
			path, owner := newInstallation(t)
			copied := copyInstallation(t, path)
			alpacon := newTestAlpacon(t, owner)
			clone := startAgent(t, alpacon, copied, onHost(bareHost(evidence)))
			require.Eventually(t, func() bool { return len(clone.failures()) > 1 }, 5*time.Second, time.Millisecond)
			assert.Empty(t, alpacon.attempts())
			for _, err := range clone.failures() {
				require.ErrorIs(t, err, errUnclearHost)
			}
			assert.NotNil(t, bindingOf(t, clone).RegisteredOn)
			startAgent(t, alpacon, path).admitted(nil)
			assert.Equal(t, []string{owner}, alpacon.attempts())
		})
	}
}

func TestTheNewKeyOfAHostWithoutAFirmwareID(t *testing.T) {
	onTestHost(t, bareHost(cardA))
	alpacon, path := refusedInstallation(t)
	agent := startAgent(t, alpacon, path)
	offered := waitForAttempts(t, alpacon, 2)[1]
	agent.stop()
	alpacon.mu.Lock()
	alpacon.owner = offered
	alpacon.mu.Unlock()

	copied := copyInstallation(t, path)
	before := len(alpacon.attempts())
	clone := startAgent(t, alpacon, copied, onHost(bareHost(cardB)))
	assert.NotContains(t, waitForAttempts(t, alpacon, before+3)[before:], offered)
	require.NotEmpty(t, clone.failures())
	for _, err := range clone.failures() {
		require.ErrorIs(t, err, errUnclearHost)
	}
	clone.stop()
	startAgent(t, alpacon, path, onHost(bareHost(rebootedA))).admitted(nil)
}

// After the first admission the server decides, so a host can change its hardware.
func TestAnAdmittedServerCanMove(t *testing.T) {
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	agent := startAgent(t, alpacon, path)
	agent.admitted(nil)
	require.Eventually(t, func() bool { return bindingOf(t, agent).RegisteredOn == nil }, 5*time.Second, time.Millisecond)
	agent.stop()
	startAgent(t, alpacon, path, onHost(fingerprint(2, 2))).admitted(nil)
}

// refusedInstallation was admitted once, and the server accepts none of its keys now.
func refusedInstallation(t *testing.T) (*testAlpacon, string) {
	t.Helper()
	path, owner := newInstallation(t)
	alpacon := newTestAlpacon(t, owner)
	agent := startAgent(t, alpacon, path)
	agent.admitted(nil)
	agent.stop()
	alpacon.mu.Lock()
	defer alpacon.mu.Unlock()
	alpacon.owner, alpacon.primary, alpacon.connects = "", nil, nil
	return alpacon, path
}

func waitForAttempts(t *testing.T, alpacon *testAlpacon, count int) []string {
	t.Helper()
	require.Eventually(t, func() bool { return len(alpacon.attempts()) >= count }, 5*time.Second, time.Millisecond)
	return alpacon.attempts()[:count]
}

func TestARefusedHostOffersOneNewKey(t *testing.T) {
	alpacon, path := refusedInstallation(t)
	agent := startAgent(t, alpacon, path)
	attempts := waitForAttempts(t, alpacon, 6)
	old, offered := attempts[0], attempts[1]
	assert.NotEqual(t, old, offered)
	assert.Equal(t, []string{old, offered, old, offered, old, offered}, attempts, "the new key comes last and stays the same")
	_, err := agent.lease.Current()
	require.ErrorIs(t, err, agentlease.ErrNoGrant, "a new key alone gives no authority")
	assert.NotContains(t, agent.keys(), offered)
	agent.stop()

	agent = startAgent(t, alpacon, path)
	require.NotNil(t, bindingOf(t, agent).Recovery)
	assert.Equal(t, offered, bindingOf(t, agent).Recovery.PublicKey, "a restart keeps the key")

	// An administrator entered it for the original server.
	alpacon.mu.Lock()
	alpacon.owner = offered
	alpacon.mu.Unlock()
	agent.admitted(nil)
	assert.Equal(t, []string{offered}, agent.keys())
	assert.Nil(t, bindingOf(t, agent).Recovery)
}

func TestACopyNeverUsesTheNewKeyOfItsSource(t *testing.T) {
	for name, host := range map[string]identity.Fingerprint{
		"another machine":         fingerprint(2, 2),
		"an image of the machine": fingerprint(2, 1),
	} {
		t.Run(name, func(t *testing.T) {
			alpacon, path := refusedInstallation(t)
			source := startAgent(t, alpacon, path)
			offered := waitForAttempts(t, alpacon, 2)[1]
			source.stop()
			copied := copyInstallation(t, path)
			before := len(alpacon.attempts())
			clone := startAgent(t, alpacon, copied, onHost(host))
			attempts := waitForAttempts(t, alpacon, before+4)[before:]
			assert.NotContains(t, attempts, offered)
			assert.Equal(t, bindingOf(t, clone).Recovery.PublicKey, attempts[1])
			assert.Equal(t, host, bindingOf(t, clone).Recovery.Host)
		})
	}
}

// A host that cannot be recognized now may be the one that made the key.
func TestTheNewKeyStaysWhileTheHostIsUnclear(t *testing.T) {
	for name, host := range map[string]identity.Fingerprint{
		"no identifiers":    {Version: 1, Platform: "linux"},
		"no firmware":       {Version: 1, Platform: "linux", OSInstall: hostID(1)},
		"another container": fingerprint(1, 2),
	} {
		t.Run(name, func(t *testing.T) {
			alpacon, path := refusedInstallation(t)
			agent := startAgent(t, alpacon, path)
			offered := waitForAttempts(t, alpacon, 2)[1]
			agent.stop()

			before := len(alpacon.attempts())
			agent = startAgent(t, alpacon, path, onHost(host))
			attempts := waitForAttempts(t, alpacon, before+3)[before:]
			assert.Len(t, slices.Compact(attempts), 1, "only the old key was tried")
			assert.NotContains(t, attempts, offered)
			require.NotNil(t, bindingOf(t, agent).Recovery)
			assert.Equal(t, offered, bindingOf(t, agent).Recovery.PublicKey)
			require.NotEmpty(t, agent.failures())
			for _, err := range agent.failures() {
				require.ErrorIs(t, err, errUnclearHost)
			}
			agent.stop()

			alpacon.mu.Lock()
			alpacon.owner = offered
			alpacon.mu.Unlock()
			startAgent(t, alpacon, path).admitted(nil)
		})
	}
}

// Without identifiers a copy could not be told from this host.
func TestAnUnrecognizableHostOffersNoKey(t *testing.T) {
	alpacon, path := refusedInstallation(t)
	agent := startAgent(t, alpacon, path, onHost(identity.Fingerprint{Version: 1, Platform: "linux", MAC: hostID(1)}))
	attempts := waitForAttempts(t, alpacon, 3)
	assert.Len(t, slices.Compact(attempts), 1)
	assert.Nil(t, bindingOf(t, agent).Recovery)
}

// A key is of no use on a host that could not be recognized later.
func TestAHostOffersAKeyOnceItCanBeRecognized(t *testing.T) {
	onTestHost(t, bareHost(firstBoot))
	alpacon, path := refusedInstallation(t)
	var host atomic.Pointer[identity.Fingerprint]
	set := func(evidence identity.Evidence) {
		current := bareHost(evidence)
		host.Store(&current)
	}
	changing := func(r *Runtime) {
		r.config.Fingerprint = func(context.Context, []byte, bool) (identity.Fingerprint, error) { return *host.Load(), nil }
	}
	set(identity.Evidence{})
	agent := startAgent(t, alpacon, path, changing)
	assert.Len(t, slices.Compact(waitForAttempts(t, alpacon, 3)), 1, "only the old key was tried")
	assert.Nil(t, bindingOf(t, agent).Recovery)

	set(firstBoot)
	require.Eventually(t, func() bool { return bindingOf(t, agent).Recovery != nil }, 5*time.Second, time.Millisecond)
	recovery := bindingOf(t, agent).Recovery
	same, known := identity.SameInstallation(recovery.Host, *host.Load())
	assert.True(t, same && known, "show-code would not print the key")
	before := len(alpacon.attempts())
	attempts := waitForAttempts(t, alpacon, before+4)
	agent.stop()
	slices.Sort(attempts)
	assert.Len(t, slices.Compact(attempts), 2, "one new key was made")
	assert.Contains(t, attempts, recovery.PublicKey)

	alpacon.mu.Lock()
	alpacon.owner = recovery.PublicKey
	alpacon.mu.Unlock()
	agent = startAgent(t, alpacon, path, changing)
	agent.admitted(nil)
	assert.Equal(t, []string{recovery.PublicKey}, agent.keys())
}

// The server takes a key for the one of a copy once it saw it beside the source.
func TestTheNewKeyEndsWhenAnotherHostIsConnected(t *testing.T) {
	alpacon, path := refusedInstallation(t)
	copied := copyInstallation(t, path)
	agent := startAgent(t, alpacon, path)
	old := waitForAttempts(t, alpacon, 2)[0]
	agent.stop()
	alpacon.mu.Lock()
	alpacon.owner = old
	alpacon.mu.Unlock()
	startAgent(t, alpacon, copied).admitted(nil)

	agent = startAgent(t, alpacon, path)
	require.Eventually(t, func() bool { return bindingOf(t, agent).Candidate != nil }, 5*time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return bindingOf(t, agent).Recovery == nil }, 5*time.Second, time.Millisecond)
}

func TestTheNewKeyEndsWithTheIdentity(t *testing.T) {
	alpacon, path := refusedInstallation(t)
	agent := startAgent(t, alpacon, path)
	waitForAttempts(t, alpacon, 2)
	require.NotNil(t, bindingOf(t, agent).Recovery)
	alpacon.setRefusals(&testRefusal{status: 403, code: "agent_identity_retired"})
	require.Eventually(t, func() bool { return bindingOf(t, agent).Recovery == nil }, 5*time.Second, time.Millisecond)
}
