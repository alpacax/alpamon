package planstep

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func openTestStore(ctx context.Context, path string) (*Store, error) {
	return openWithClocks(ctx, path, "s1", "prod", func() time.Time { return time.Unix(600, 0) }, bootClock)
}

func TestStoreQuarantineAndReplay(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nonces.sqlite3")
	s, err := openTestStore(ctx, path)
	require.NoError(t, err)
	epoch, elapsed, err := s.clock()
	require.NoError(t, err)
	s.wall = func() time.Time { return time.Unix(1000, 0) }
	s.clock = func() (string, time.Duration, error) { return epoch, elapsed + 359*time.Second, nil }
	claim := Claim{Enrollment: "e1", Nonce: make([]byte, 16), CommandID: "c1", IssuedAt: 1000, ExpiresAt: 1300, SessionExpiresAt: 1600}
	_, err = s.Consume(ctx, claim)
	require.ErrorIs(t, err, ErrQuarantine)
	s.clock = func() (string, time.Duration, error) { return epoch, elapsed + 360*time.Second, nil }
	_, err = s.Consume(ctx, claim)
	require.NoError(t, err)
	require.NoError(t, s.Close())

	s, err = openTestStore(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, s.Close()) })
	s.wall = func() time.Time { return time.Unix(1000, 0) }
	s.clock = func() (string, time.Duration, error) { return epoch, elapsed + 360*time.Second, nil }
	_, err = s.Consume(ctx, claim)
	assert.ErrorIs(t, err, ErrConsumed)
}

func TestStoreCanAdmitChecksQuarantineAndClock(t *testing.T) {
	ctx := context.Background()
	store, err := openTestStore(ctx, filepath.Join(t.TempDir(), "nonces.sqlite3"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	var epoch string
	var admitAfter int64
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT epoch, admit_after FROM state WHERE id = 1").Scan(&epoch, &admitAfter))
	elapsed := time.Duration(admitAfter) - time.Nanosecond
	store.clock = func() (string, time.Duration, error) { return epoch, elapsed, nil }
	store.wall = func() time.Time { return time.Unix(1000, 0) }
	assert.False(t, store.CanAdmit(ctx), "quarantine has not elapsed")
	elapsed++
	assert.True(t, store.CanAdmit(ctx), "readiness begins at admit_after")

	_, err = store.db.ExecContext(ctx, "UPDATE state SET clock_violation = 1 WHERE id = 1")
	require.NoError(t, err)
	assert.False(t, store.CanAdmit(ctx), "a latched violation suppresses readiness after quarantine")
	_, err = store.db.ExecContext(ctx, "UPDATE state SET clock_violation = 0 WHERE id = 1")
	require.NoError(t, err)
	assert.True(t, store.CanAdmit(ctx))

	epoch = "changed-epoch"
	elapsed = time.Second
	assert.False(t, store.CanAdmit(ctx), "a new boot intentionally requires another quarantine")
	elapsed += quarantine
	assert.True(t, store.CanAdmit(ctx), "the new boot becomes ready after its own quarantine")
}

func TestStoreClockJumpCapsFloor(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, filepath.Join(t.TempDir(), "nonces.sqlite3"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, s.Close()) })
	epoch, elapsed, err := s.clock()
	require.NoError(t, err)
	s.clock = func() (string, time.Duration, error) { return epoch, elapsed + quarantine, nil }
	var wall int64 = 1000
	s.wall = func() time.Time { return time.Unix(wall, 0) }
	claim := Claim{Enrollment: "e1", Nonce: make([]byte, 16), CommandID: "c1", IssuedAt: 1000, ExpiresAt: 1300, SessionExpiresAt: 1600}
	_, err = s.Consume(ctx, claim)
	require.NoError(t, err)
	other := claim
	other.CommandID, other.Nonce = "c2", bytes.Repeat([]byte{1}, 16)
	wall = 5000
	_, err = s.Consume(ctx, other)
	require.ErrorIs(t, err, ErrExpired)
	wall = 1060
	_, err = s.Consume(ctx, claim)
	assert.ErrorIs(t, err, ErrConsumed)
	wall = 1059
	_, err = s.Consume(ctx, other)
	assert.ErrorIs(t, err, ErrClock)
	wall = 1060
	_, err = s.Consume(ctx, other)
	assert.ErrorIs(t, err, ErrClock)
}

func TestStoreRejectsWrongBindingAndPreservesCorruption(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nonces.sqlite3")
	store, err := Open(ctx, path, "s1", "prod")
	require.NoError(t, err)
	require.NoError(t, store.Close())
	_, err = Open(ctx, path, "s2", "prod")
	require.ErrorIs(t, err, errStoreState)
	_, err = Open(ctx, path, "s1", "dev")
	require.ErrorIs(t, err, errStoreState)
	for _, content := range [][]byte{nil, []byte("SQLite format 3\x00"), []byte("corrupt bytes")} {
		require.NoError(t, os.WriteFile(path, content, 0o600))
		_, err = Open(ctx, path, "s1", "prod")
		require.Error(t, err)
		actual, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, string(content), string(actual))
	}
}

func TestStoreQuarantineAfterWipeAndLostEpoch(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nonces.sqlite3")
	first, err := openTestStore(ctx, path)
	require.NoError(t, err)
	epoch, elapsed, err := first.clock()
	require.NoError(t, err)
	var wall int64 = 1000
	first.wall = func() time.Time { return time.Unix(wall, 0) }
	first.clock = func() (string, time.Duration, error) { return epoch, elapsed + quarantine, nil }
	old := Claim{Enrollment: "e1", Nonce: make([]byte, 16), CommandID: "c1", IssuedAt: 1060, ExpiresAt: 1360, SessionExpiresAt: 1660}
	_, err = first.Consume(ctx, old)
	require.NoError(t, err)
	require.NoError(t, first.Close())
	require.NoError(t, os.Remove(path))

	second, err := openWithClocks(ctx, path, "s1", "prod", func() time.Time { return time.Unix(wall, 0) }, bootClock)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, second.Close()) })
	_, elapsed, err = second.clock()
	require.NoError(t, err)
	second.wall = func() time.Time { return time.Unix(wall, 0) }
	var elapsedSinceReset time.Duration
	second.clock = func() (string, time.Duration, error) {
		return epoch, elapsed + elapsedSinceReset, nil
	}
	wall = 5000
	elapsedSinceReset = 359 * time.Second
	_, err = second.Consume(ctx, old)
	require.ErrorIs(t, err, ErrQuarantine)
	wall = 1360
	elapsedSinceReset = quarantine
	_, err = second.Consume(ctx, old)
	require.ErrorIs(t, err, ErrExpired)
	fresh := Claim{Enrollment: "e1", Nonce: bytes.Repeat([]byte{1}, 16), CommandID: "c2", IssuedAt: 1360, ExpiresAt: 1660, SessionExpiresAt: 1960}
	_, err = second.Consume(ctx, fresh)
	require.NoError(t, err)

	epoch = "different-monotonic-epoch"
	elapsedSinceReset = 0
	fresh.CommandID, fresh.Nonce = "c3", bytes.Repeat([]byte{2}, 16)
	_, err = second.Consume(ctx, fresh)
	require.ErrorIs(t, err, ErrQuarantine)
	elapsedSinceReset = 359 * time.Second
	_, err = second.Consume(ctx, fresh)
	assert.ErrorIs(t, err, ErrQuarantine)
}

func TestStoreRejectsRollbackAfterReset(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nonces.sqlite3")
	first, err := openTestStore(ctx, path)
	require.NoError(t, err)
	epoch, elapsed, err := first.clock()
	require.NoError(t, err)
	first.clock = func() (string, time.Duration, error) { return epoch, elapsed + quarantine, nil }
	wall := time.Unix(1000, 0)
	first.wall = func() time.Time { return wall }
	claim := Claim{Enrollment: "e1", Nonce: make([]byte, 16), CommandID: "c1", IssuedAt: wall.Unix() + skew, ExpiresAt: wall.Unix() + 360, SessionExpiresAt: wall.Unix() + 600}
	_, err = first.Consume(ctx, claim)
	require.NoError(t, err)
	require.NoError(t, first.Close())
	require.NoError(t, os.Remove(path))

	store, err := openWithClocks(ctx, path, "s1", "prod", func() time.Time { return wall }, bootClock)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	var admitAfter int64
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT admit_after FROM state").Scan(&admitAfter))
	store.clock = func() (string, time.Duration, error) { return epoch, time.Duration(admitAfter), nil }
	store.wall = func() time.Time { return wall }
	_, err = store.Consume(ctx, claim)
	assert.ErrorIs(t, err, ErrClock)
	assert.False(t, store.CanAdmit(ctx))
	var seededFloor int64
	require.NoError(t, store.db.QueryRowContext(ctx, "SELECT floor FROM state").Scan(&seededFloor))
	assert.Equal(t, wall.Unix(), seededFloor)
	wall = wall.Add(quarantine - time.Duration(skew)*time.Second)
	assert.True(t, store.CanAdmit(ctx), "the current wall clock is now within skew of the elapsed-clock projection")
	_, err = store.Consume(ctx, claim)
	assert.ErrorIs(t, err, ErrExpired, "skew tolerance cannot extend a pre-reset grant")
}

func TestStorePruneUsesStrictRetentionBoundary(t *testing.T) {
	ctx := context.Background()
	store, err := openTestStore(ctx, filepath.Join(t.TempDir(), "nonces.sqlite3"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	_, err = store.db.ExecContext(ctx, "INSERT INTO consumed (enrollment, environment, nonce, command_id, session_expiry, exit_code) VALUES ('e1', 'prod', zeroblob(16), 'c1', 1000, 0)")
	require.NoError(t, err)
	for _, tc := range []struct{ floor, count int }{{1060, 1}, {1061, 0}} {
		_, err = store.db.ExecContext(ctx, "UPDATE state SET highest = 1100, floor = ?", tc.floor)
		require.NoError(t, err)
		require.NoError(t, store.Prune(ctx))
		var count int
		require.NoError(t, store.db.QueryRowContext(ctx, "SELECT count(*) FROM consumed").Scan(&count))
		assert.Equal(t, tc.count, count)
	}
}

func TestStoreRejectsLockTimeoutAndCapacity(t *testing.T) {
	ctx := context.Background()
	store, err := openTestStore(ctx, filepath.Join(t.TempDir(), "nonces.sqlite3"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	epoch, elapsed, err := store.clock()
	require.NoError(t, err)
	store.clock = func() (string, time.Duration, error) { return epoch, elapsed + quarantine, nil }
	store.wall = func() time.Time { return time.Unix(1000, 0) }
	claim := Claim{Enrollment: "e1", Nonce: make([]byte, 16), CommandID: "c1", IssuedAt: 1000, ExpiresAt: 1300, SessionExpiresAt: 1600}

	conn, err := store.db.Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
	require.NoError(t, err)
	_, err = store.Consume(ctx, claim)
	require.ErrorContains(t, err, "database is locked")
	_, err = conn.ExecContext(ctx, "ROLLBACK")
	require.NoError(t, err)

	_, err = store.db.ExecContext(ctx, `
		WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?)
		INSERT INTO consumed SELECT 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'prod',
		CAST(printf('%016d', (i * 1163) % 65537) AS BLOB), printf('bbbbbbbb-bbbb-4bbb-8bbb-%012d', i), 1800000000, 0 FROM n
	`, maxRows)
	require.NoError(t, err)
	var pages, pageSize int
	require.NoError(t, store.db.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages))
	require.NoError(t, store.db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize))
	assert.LessOrEqual(t, pages*pageSize, maxFileBytes)
	t.Logf("%d retained nonce rows occupy %d bytes", maxRows, pages*pageSize)
	_, err = store.Consume(ctx, claim)
	assert.ErrorContains(t, err, "store is full")
}

func TestStoreFreshnessBoundaries(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name                  string
		issued, expires, wall int64
		want                  error
	}{
		{"just before expiry", 1000, 1300, 1299, nil},
		{"at expiry", 1000, 1300, 1300, ErrExpired},
		{"future by 60", 1060, 1300, 1000, nil},
		{"future by 61", 1061, 1300, 1000, ErrClock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := openTestStore(ctx, filepath.Join(t.TempDir(), "nonces.sqlite3"))
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, store.Close()) })
			epoch, elapsed, err := store.clock()
			require.NoError(t, err)
			store.clock = func() (string, time.Duration, error) { return epoch, elapsed + quarantine, nil }
			store.wall = func() time.Time { return time.Unix(tc.wall, 0) }
			deadline, err := store.Consume(ctx, Claim{
				Enrollment: "e1", Nonce: make([]byte, 16), CommandID: "c1", IssuedAt: tc.issued, ExpiresAt: tc.expires, SessionExpiresAt: tc.expires + 300,
			})
			if tc.want != nil {
				assert.ErrorIs(t, err, tc.want)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expires, deadline.Unix())
			store.wall = func() time.Time { return time.Unix(tc.expires, 0) }
			assert.ErrorIs(t, store.CheckStart(ctx, deadline, tc.issued, tc.expires), ErrExpired)
		})
	}
}

func TestStoreAmbiguousCommitReturnsNoAuthority(t *testing.T) {
	ctx := context.Background()
	store, err := openTestStore(ctx, filepath.Join(t.TempDir(), "nonces.sqlite3"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	epoch, elapsed, err := store.clock()
	require.NoError(t, err)
	store.clock = func() (string, time.Duration, error) { return epoch, elapsed + quarantine, nil }
	store.wall = func() time.Time { return time.Unix(1000, 0) }
	claim := Claim{Enrollment: "e1", Nonce: make([]byte, 16), CommandID: "c1", IssuedAt: 1000, ExpiresAt: 1300, SessionExpiresAt: 1600}

	errLostCommit := errors.New("commit result unavailable")
	store.commit = func(ctx context.Context, conn *sql.Conn) error {
		if err := commitTransaction(ctx, conn); err != nil {
			return err
		}
		return errLostCommit
	}
	deadline, err := store.Consume(ctx, claim)
	require.ErrorIs(t, err, errLostCommit)
	assert.True(t, deadline.IsZero())

	store.commit = commitTransaction
	_, err = store.Consume(ctx, claim)
	assert.ErrorIs(t, err, ErrConsumed)
}
