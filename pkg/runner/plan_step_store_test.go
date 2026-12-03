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
	"golang.org/x/sys/unix"
)

func TestPlanStepStoreRetriesLockedOpenAndPreservesNonces(t *testing.T) {
	var uptime unix.Timespec
	require.NoError(t, unix.ClockGettime(unix.CLOCK_BOOTTIME, &uptime))
	if uptime.Sec < 360 {
		t.Skip("store readiness requires six minutes of boot clock")
	}
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nonces.sqlite3")
	initialization, err := planstep.Open(ctx, path, "s1", "prod")
	require.NoError(t, err)
	require.NoError(t, initialization.Close())
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	_, err = db.ExecContext(ctx, "UPDATE state SET anchor_boot = 0, admit_after = ?", int64(360*time.Second))
	require.NoError(t, err)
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
		return planstep.Open(ctx, path, "s1", "prod")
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
