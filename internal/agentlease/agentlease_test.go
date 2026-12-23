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
		first := lease.Install("vector", "id.secret", time.Now().Add(10*time.Second))
		assert.Same(t, first, <-waited)
		shared := http.Header{"Origin": {"server"}}
		assert.Equal(t, http.Header{
			"Origin": {"server"}, FingerprintHeader: {"vector"}, LeaseHeader: {"id.secret"},
		}, first.Apply(shared))
		assert.Len(t, shared, 1, "a header that other connections share must not change")

		time.Sleep(9 * time.Second)
		require.True(t, first.Extend(time.Now().Add(10*time.Second)))
		time.Sleep(9 * time.Second)
		assert.True(t, first.Live())
		time.Sleep(time.Second)
		assert.False(t, first.Live())
		assert.False(t, first.Extend(time.Now().Add(time.Hour)), "a late renewal must not revive a grant")
		_, err = lease.Current()
		require.ErrorIs(t, err, ErrNoGrant)
	})
}

func TestEndRunsEachCallbackOnce(t *testing.T) {
	var lease Lease
	lease.Protect()
	first := lease.Install("vector", "one", time.Now().Add(time.Hour))
	var ended, forgotten, late int
	first.OnEnd(func() { ended++ })
	first.OnEnd(func() { forgotten++ })()
	second := lease.Install("vector", "two", time.Now().Add(time.Hour))
	assert.Equal(t, 1, ended, "a new grant ends the previous one")
	assert.Zero(t, forgotten)
	first.OnEnd(func() { late++ })
	assert.Equal(t, 1, late, "a connection opened under an ended grant must close")
	<-first.Done()
	first.End()
	assert.Equal(t, 1, ended)
	assert.True(t, second.Live())
	assert.False(t, first.Extend(time.Now().Add(time.Hour)))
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
