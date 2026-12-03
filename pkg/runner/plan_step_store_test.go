//go:build linux

package runner

import (
	"context"
	"database/sql"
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
	_, err = db.ExecContext(ctx, "UPDATE state SET anchor_boot = 0, anchor_wall = 0, floor = 0, admit_after = ?", int64(360*time.Second))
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
	reports := 0
	report := func() bool {
		reports++
		store := get()
		return store != nil && store.CanAdmit(ctx)
	}
	advertised := refreshPlanStepStore(ctx, get(), false, report)
	assert.False(t, advertised)
	assert.Zero(t, reports)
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
	assert.True(t, refreshPlanStepStore(ctx, recovered, advertised, report))
	assert.Equal(t, 1, reports)

	var recorded []byte
	require.NoError(t, db.QueryRowContext(ctx, "SELECT nonce FROM consumed WHERE command_id = 'c1'").Scan(&recorded))
	assert.Equal(t, nonce, recorded)
}
