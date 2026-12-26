package agentlease

import (
	"context"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUnprotectedInstallationNeverWaitsOrAddsHeaders(t *testing.T) {
	var lease Lease
	grant, err := lease.Wait(t.Context())
	require.NoError(t, err)
	require.Nil(t, grant)
	header := http.Header{"Authorization": {"key"}}
	assert.Equal(t, http.Header{"Authorization": {"key"}}, grant.Apply(header))
	assert.True(t, grant.Live())
	assert.Nil(t, grant.Done())
	grant.OnEnd(func() { t.Error("an unprotected installation has no grant to end") })()
	grant.End()
	assert.Nil(t, grant.Apply(nil))
}

func TestProtectedInstallationNeedsALiveGrant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var lease Lease
		lease.Protect()
		_, err := lease.Current()
		require.ErrorIs(t, err, ErrNoGrant)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err = lease.Wait(ctx)
		require.ErrorIs(t, err, ErrNoGrant)

		waited := make(chan *Grant, 1)
		go func() {
			grant, err := lease.Wait(t.Context())
			assert.NoError(t, err)
			waited <- grant
		}()
		synctest.Wait()
		first := lease.Install("vector", "id.secret", "1", Now().Add(10*time.Second))
		assert.Same(t, first, <-waited)
		shared := http.Header{"Origin": {"server"}}
		assert.Equal(t, http.Header{
			"Origin": {"server"}, FingerprintHeader: {"vector"}, LeaseHeader: {"id.secret"},
		}, first.Apply(shared))
		assert.Len(t, shared, 1, "a header that other connections share must not change")

		time.Sleep(9 * time.Second)
		require.True(t, first.Extend(Now().Add(10*time.Second)))
		time.Sleep(9 * time.Second)
		assert.True(t, first.Live())
		time.Sleep(time.Second)
		assert.False(t, first.Live())
		assert.False(t, first.Extend(Now().Add(time.Hour)), "a late renewal must not revive a grant")
		_, err = lease.Current()
		require.ErrorIs(t, err, ErrNoGrant)
	})
}

func TestEndRunsEachCallbackOnce(t *testing.T) {
	var lease Lease
	lease.Protect()
	first := lease.Install("vector", "one", "1", Now().Add(time.Hour))
	var ended, forgotten, late int
	first.OnEnd(func() { ended++ })
	first.OnEnd(func() { forgotten++ })()
	second := lease.Install("vector", "two", "1", Now().Add(time.Hour))
	assert.Equal(t, 1, ended, "a new grant ends the previous one")
	assert.Zero(t, forgotten)
	first.OnEnd(func() { late++ })
	assert.Equal(t, 1, late, "a connection opened under an ended grant must close")
	<-first.Done()
	first.End()
	assert.Equal(t, 1, ended)
	assert.True(t, second.Live())
	assert.False(t, first.Extend(Now().Add(time.Hour)))
}

func TestStripRemovesEveryProof(t *testing.T) {
	header := http.Header{}
	for _, name := range []string{FingerprintHeader, LeaseHeader, ChallengeHeader, KeyHeader, ProofHeader, SourceHeader} {
		header.Set(name, "value")
	}
	header.Set("User-Agent", "alpamon")
	Strip(header)
	assert.Equal(t, http.Header{"User-Agent": {"alpamon"}}, header)
}

func TestADeadlineRunsWhileTheMachineIsSuspended(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var away time.Duration
		previous := suspended
		defer func() { suspended = previous }()
		suspended = func() time.Duration { return away }

		var lease Lease
		lease.Protect()
		sent := Now()
		grant := lease.Install("vector", "id.secret", "1", sent.Add(30*time.Second))
		time.Sleep(time.Second)
		away = 28 * time.Second
		assert.True(t, grant.Live())
		assert.Equal(t, time.Second, sent.Add(30*time.Second).Until())
		away += time.Second
		assert.False(t, grant.Live(), "the grant ended while the machine was suspended")
		assert.False(t, grant.Extend(Now().Add(time.Minute)))
		_, err := lease.Current()
		require.ErrorIs(t, err, ErrNoGrant)
		assert.True(t, sent.Add(30*time.Second).Passed(), "a reply after the suspension is late too")

		// Where the system does not tell, the wall clock does.
		grant = lease.Install("vector", "id.secret", "1", Now().Add(30*time.Second))
		grant.deadline.wall = grant.deadline.wall.Add(-time.Hour)
		assert.False(t, grant.Live())
		// A wall clock that was set back gives no more time.
		grant = lease.Install("vector", "id.secret", "1", Now().Add(30*time.Second))
		grant.deadline.wall = grant.deadline.wall.Add(time.Hour)
		assert.True(t, grant.Live())
		time.Sleep(30 * time.Second)
		assert.False(t, grant.Live())
	})
}

func TestTheSystemTellsHowLongItWasSuspended(t *testing.T) {
	first := suspended()
	assert.GreaterOrEqual(t, first, time.Duration(0))
	assert.InDelta(t, first, suspended(), float64(time.Second))
}

func TestWorkStartsOnlyUnderItsOwnGrant(t *testing.T) {
	previous := Agent
	t.Cleanup(func() { Agent = previous })
	Agent = &Lease{}
	require.NoError(t, Begin(t.Context()), "unprotected")
	grant, err := ForRequest(WithGrant(t.Context(), nil))
	require.NoError(t, err)
	assert.Nil(t, grant)

	Agent.Protect()
	first := Agent.Install("", "first", "1", Now().Add(time.Minute))
	waiting, running := WithGrant(t.Context(), first), WithGrant(t.Context(), first)
	require.NoError(t, CheckStart(waiting))
	require.NoError(t, Begin(running))
	grant, err = ForRequest(running)
	require.NoError(t, err)
	assert.Same(t, first, grant)

	second := Agent.Install("", "second", "1", Now().Add(time.Minute))
	assert.ErrorIs(t, Begin(waiting), ErrEnded)
	assert.ErrorIs(t, CheckStart(waiting), ErrEnded, "a refused start is not a start")
	assert.NoError(t, Begin(running))
	_, err = ForRequest(waiting)
	assert.ErrorIs(t, err, ErrEnded)
	_, err = ForRequest(running)
	assert.ErrorIs(t, err, errEndedSince)
	grant, err = ForRequest(t.Context()) // not the work of a command
	require.NoError(t, err)
	assert.Same(t, second, grant)
}

func TestOnStartRunsWhenTheWorkStarts(t *testing.T) {
	ran := 0
	start := func() { ran++ }
	OnStart(t.Context(), start)
	OnStart(WithGrant(t.Context(), nil), start)
	assert.Equal(t, 2, ran, "at once without a grant")
	assert.True(t, HasStarted(t.Context()))

	lease := &Lease{}
	lease.Protect()
	grant := lease.Install("", "", "1", Now().Add(time.Minute))
	ctx := WithGrant(t.Context(), grant)
	OnStart(ctx, start)
	Started(Probe(ctx))
	assert.Equal(t, 2, ran)
	assert.False(t, HasStarted(ctx))
	require.NoError(t, Begin(ctx))
	require.NoError(t, Begin(ctx))
	assert.Equal(t, 3, ran)
	assert.True(t, HasStarted(ctx))
	OnStart(ctx, start)
	assert.Equal(t, 4, ran, "at once after the start")

	ended := WithGrant(t.Context(), grant)
	OnStart(ended, start)
	grant.End()
	require.ErrorIs(t, Begin(ended), ErrEnded)
	assert.Equal(t, 4, ran)
}
