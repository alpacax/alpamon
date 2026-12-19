//go:build linux

package runner

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/planstep"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlanStepStoreRetriesLockedOpenAndPreservesNonces(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nonces.sqlite3")
	var clock planStepTestClock
	initialization, err := clock.open(ctx, path, false)
	require.NoError(t, err)
	require.NoError(t, initialization.Close())
	clock.uptime += 360 * time.Second
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	nonce := []byte("0123456789abcdef")
	_, err = db.ExecContext(ctx,
		"INSERT INTO consumed (enrollment, environment, nonce, command_id, session_expiry) VALUES (?, ?, ?, ?, ?)",
		"e1", "prod", nonce, "c1", time.Now().Add(time.Minute).Unix())
	require.NoError(t, err)

	conn, err := db.Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
	require.NoError(t, err)
	now := time.Now()
	attempts := 0
	get := newPlanStepStoreGetter(func(replacement bool) (*planstep.Store, error) {
		attempts++
		return clock.open(ctx, path, replacement)
	}, func() time.Time { return now })
	assert.Nil(t, get())
	assert.Equal(t, 1, attempts)
	_, err = conn.ExecContext(ctx, "ROLLBACK")
	require.NoError(t, err)

	now = now.Add(planStepStoreRetryInterval - time.Nanosecond)
	assert.Nil(t, get())
	assert.Equal(t, 1, attempts)
	now = now.Add(time.Nanosecond)
	recovered := get()
	require.NotNil(t, recovered)
	t.Cleanup(func() { assert.NoError(t, recovered.Close()) })
	assert.Same(t, recovered, get())
	assert.Equal(t, 2, attempts)
	assert.True(t, recovered.CanAdmit(ctx))

	nowUnix := time.Now().Unix()
	_, err = recovered.Consume(ctx, planstep.Claim{Enrollment: "e1", Nonce: nonce, CommandID: "c1", IssuedAt: nowUnix, ExpiresAt: nowUnix + 30, SessionExpiresAt: nowUnix + 60})
	assert.ErrorIs(t, err, planstep.ErrConsumed)
	require.NoError(t, os.Remove(path))
	reopened := get()
	require.NotNil(t, reopened)
	require.NotSame(t, recovered, reopened)
	defer func() { assert.NoError(t, reopened.Close()) }()
	assert.False(t, reopened.CanAdmit(ctx))
	require.NoError(t, os.Truncate(path, 0))
	restored := get()
	require.NotNil(t, restored)
	require.NotSame(t, reopened, restored)
	defer func() { assert.NoError(t, restored.Close()) }()
	assert.False(t, restored.CanAdmit(ctx))
}

func TestPlanStepReplacementRestartsQuarantine(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "nonces.sqlite3")
	var clock planStepTestClock
	get := newPlanStepStoreGetter(func(replacement bool) (*planstep.Store, error) { return clock.open(ctx, path, replacement) }, time.Now)
	store := get()
	require.NotNil(t, store)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	clock.uptime += 360 * time.Second
	require.True(t, store.CanAdmit(ctx))
	now := time.Now().Unix()
	claim := planstep.Claim{Enrollment: "e", Nonce: make([]byte, 16), CommandID: "c", IssuedAt: now, ExpiresAt: now + 300, SessionExpiresAt: now + 600}
	_, err := store.Consume(ctx, claim)
	require.NoError(t, err)
	snapshot, err := os.ReadFile(path)
	require.NoError(t, err)
	replacement := path + ".copy"
	require.NoError(t, os.WriteFile(replacement, snapshot, 0600))
	require.NoError(t, os.Rename(replacement, path))
	store = get()
	require.NotNil(t, store)
	clock.uptime += 360*time.Second - time.Nanosecond
	assert.False(t, store.CanAdmit(ctx))
	_, err = store.Consume(ctx, claim)
	assert.ErrorIs(t, err, planstep.ErrConsumed)
	claim.Nonce[0]++
	_, err = store.Consume(ctx, claim)
	assert.ErrorIs(t, err, planstep.ErrQuarantine)
	clock.uptime++
	require.True(t, store.CanAdmit(ctx))
}

func TestCapabilityPublisherConnectAndChanges(t *testing.T) {
	var publisher capabilityPublisher
	current := []string{"plan_step_signature_v1"}
	caps := func() []string { return current }
	var reports [][]string
	send := func(list []string) bool { reports = append(reports, list); return true }
	publisher.publish(true, caps, send)
	current = []string{}
	publisher.publish(false, caps, send)
	publisher.publish(false, caps, send)
	current = []string{"plan_step_signature_v1"}
	publisher.publish(false, caps, send)
	publisher.publish(true, caps, send)
	assert.Equal(t, [][]string{{"plan_step_signature_v1"}, {}, {"plan_step_signature_v1"}, {"plan_step_signature_v1"}}, reports)
}

type planStepTestClock struct{ uptime time.Duration }

func (clock *planStepTestClock) open(ctx context.Context, path string, replacement bool) (*planstep.Store, error) {
	store, _, err := clock.openWithDB(ctx, path, replacement)
	return store, err
}

func (clock *planStepTestClock) openWithDB(ctx context.Context, path string, replacement bool) (*planstep.Store, *sql.DB, error) {
	return planstep.OpenWithClocks(ctx, path, "s1", "prod", replacement, time.Now, func() (string, time.Duration, error) {
		return "fixture", clock.uptime, nil
	})
}

func readyPlanStepStore(t *testing.T, path string, uptime time.Duration) (*planstep.Store, *sql.DB) {
	t.Helper()
	clock := planStepTestClock{uptime: uptime}
	store, db, err := clock.openWithDB(t.Context(), path, false)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	require.False(t, store.CanAdmit(t.Context()))
	clock.uptime += 360 * time.Second
	require.True(t, store.CanAdmit(t.Context()))
	return store, db
}

func TestPlanStepRefusalBacklogIsBounded(t *testing.T) {
	var wc WebsocketClient
	entered, release, drained := make(chan struct{}), make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		close(release)
		<-drained
	})
	require.True(t, wc.queuePlanStepRefusal(func() {
		close(entered)
		<-release
	}))
	<-entered
	for range 31 {
		require.True(t, wc.queuePlanStepRefusal(func() {}))
	}
	require.True(t, wc.queuePlanStepRefusal(func() { close(drained) }))
	assert.False(t, wc.queuePlanStepRefusal(func() { t.Error("overflow ran") }))
}

func TestCommissioningDoesNotWaitForCapabilityPatch(t *testing.T) {
	var publisher capabilityPublisher
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		publisher.publish(true, func() []string { return []string{"old"} }, func([]string) bool {
			close(entered)
			<-release
			return true
		})
	}()
	defer func() { close(release); <-done }()
	<-entered
	reported := make(chan struct{})
	go func() {
		publisher.commission(func() { close(reported) })
	}()
	select {
	case <-reported:
	case <-time.After(time.Second):
		t.Fatal("commissioning waited for the capability PATCH")
	}
}
