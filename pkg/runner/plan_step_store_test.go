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
	initialization, err := clock.open(ctx, path)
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
	get := newPlanStepStoreGetter(func() (*planstep.Store, error) {
		attempts++
		return clock.open(ctx, path)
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

	var recorded []byte
	require.NoError(t, db.QueryRowContext(ctx, "SELECT nonce FROM consumed WHERE command_id = 'c1'").Scan(&recorded))
	assert.Equal(t, nonce, recorded)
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

func (clock *planStepTestClock) open(ctx context.Context, path string) (*planstep.Store, error) {
	return planstep.OpenWithClocks(ctx, path, "s1", "prod", time.Now, func() (string, time.Duration, error) {
		return "fixture", clock.uptime, nil
	})
}

func readyPlanStepStore(t *testing.T, path string, uptime time.Duration) *planstep.Store {
	t.Helper()
	clock := planStepTestClock{uptime: uptime}
	store, err := clock.open(t.Context(), path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	require.False(t, store.CanAdmit(t.Context()))
	clock.uptime += 360 * time.Second
	require.True(t, store.CanAdmit(t.Context()))
	return store
}
