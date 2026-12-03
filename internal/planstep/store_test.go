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

func testBootClock() (string, time.Duration, error) { return "test-boot", time.Second, nil }

func openTestStore(ctx context.Context, path string) (*Store, error) {
	return openWithClocks(ctx, path, "s1", "prod", false, func() time.Time { return time.Unix(600, 0) }, testBootClock)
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
	require.ErrorIs(t, err, ErrConsumed)
	claim.Nonce[0]++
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

	_, err = store.db.Exec("UPDATE state SET signed_floor=1100")
	require.NoError(t, err)
	assert.False(t, store.CanAdmit(ctx))
	store.wall = func() time.Time { return time.Unix(1100, 0) }
	assert.True(t, store.CanAdmit(ctx))

	epoch = "changed-epoch"
	elapsed = time.Second
	assert.False(t, store.CanAdmit(ctx), "a new boot intentionally requires another quarantine")
	elapsed += quarantine
	assert.True(t, store.CanAdmit(ctx), "the new boot becomes ready after its own quarantine")
}

func TestStoreClockCorrection(t *testing.T) {
	for _, fast := range []time.Duration{20 * time.Second, 9 * time.Hour} {
		t.Run(fast.String(), func(t *testing.T) {
			ctx := context.Background()
			wall := time.Unix(1000, 0).Add(fast)
			tick := time.Duration(0)
			clock := func() (string, time.Duration, error) { return "boot", tick, nil }
			store, err := openWithClocks(ctx, filepath.Join(t.TempDir(), "store"), "s1", "prod", false, func() time.Time { return wall }, clock)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, store.Close()) })
			tick = quarantine
			claim := Claim{Enrollment: "e", CommandID: "c", Nonce: make([]byte, 16), IssuedAt: 1000, ExpiresAt: 1300, SessionExpiresAt: 1600}
			_, err = store.Consume(ctx, claim)
			if fast > 300*time.Second {
				require.ErrorIs(t, err, ErrExpired)
			} else {
				require.NoError(t, err)
			}
			wall = time.Unix(1000, 0)
			assert.True(t, store.CanAdmit(ctx))
			claim.Nonce[0]++
			_, err = store.Consume(ctx, claim)
			require.NoError(t, err)
		})
	}
}

func TestStoreRetryCreation(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "store")
	_, err := openWithClocks(ctx, path, "s1", "prod", false, time.Now, func() (string, time.Duration, error) {
		return "", 0, errors.New("clock unavailable")
	})
	require.Error(t, err)
	store, err := Open(ctx, path, "s1", "prod", false)
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	assert.False(t, store.CanAdmit(ctx))
	var syncMode int
	require.NoError(t, store.db.QueryRow("PRAGMA synchronous").Scan(&syncMode))
	assert.Equal(t, 3, syncMode)
}

func TestStoreRebindsAndPreservesCorruption(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nonces.sqlite3")
	var elapsed time.Duration
	open := func(server, environment string) (*Store, error) {
		return openWithClocks(ctx, path, server, environment, false, func() time.Time { return time.Unix(1000, 0) }, func() (string, time.Duration, error) { return "boot", elapsed, nil })
	}
	store, err := open("s1", "prod")
	require.NoError(t, err)
	_, err = store.db.Exec("INSERT INTO consumed VALUES ('e','prod',zeroblob(16),'c',2000,NULL)")
	require.NoError(t, err)
	elapsed += quarantine + time.Second
	require.True(t, store.CanAdmit(ctx))
	require.NoError(t, store.Close())
	for _, binding := range [][2]string{{"s2", "prod"}, {"s2", "dev"}, {"s1", "prod"}} {
		rebound, err := open(binding[0], binding[1])
		require.NoError(t, err)
		elapsed += quarantine - time.Nanosecond
		assert.False(t, rebound.CanAdmit(ctx))
		elapsed += time.Nanosecond
		require.True(t, rebound.CanAdmit(ctx))
		var rows int
		require.NoError(t, rebound.db.QueryRow("SELECT count(*) FROM consumed").Scan(&rows))
		assert.Equal(t, 1, rows)
		if binding[0] == "s1" {
			_, err := rebound.Consume(ctx, Claim{Enrollment: "e", Nonce: make([]byte, 16), CommandID: "c", IssuedAt: 1000, ExpiresAt: 1200, SessionExpiresAt: 2000})
			assert.ErrorIs(t, err, ErrConsumed)
		}
		require.NoError(t, rebound.Close())
	}
	for _, content := range [][]byte{[]byte("SQLite format 3\x00"), []byte("corrupt bytes")} {
		require.NoError(t, os.WriteFile(path, content, 0o600))
		_, err = Open(ctx, path, "s1", "prod", false)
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

	second, err := openWithClocks(ctx, path, "s1", "prod", false, func() time.Time { return time.Unix(wall, 0) }, testBootClock)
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
	require.ErrorIs(t, err, ErrConsumed)
	fresh := Claim{Enrollment: "e1", Nonce: bytes.Repeat([]byte{1}, 16), CommandID: "c2", IssuedAt: 1360, ExpiresAt: 1660, SessionExpiresAt: 1960}
	_, err = second.Consume(ctx, fresh)
	require.NoError(t, err)

	epoch = "different-monotonic-epoch"
	elapsedSinceReset = 0
	fresh.CommandID, fresh.Nonce = "c3", bytes.Repeat([]byte{2}, 16)
	_, err = second.Consume(ctx, fresh)
	require.ErrorIs(t, err, ErrQuarantine)
	elapsedSinceReset = 359 * time.Second
	fresh.Nonce[0]++
	_, err = second.Consume(ctx, fresh)
	assert.ErrorIs(t, err, ErrQuarantine)
}

func TestStorePruneUsesStrictRetentionBoundary(t *testing.T) {
	ctx := context.Background()
	store, err := openTestStore(ctx, filepath.Join(t.TempDir(), "nonces.sqlite3"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	_, err = store.db.ExecContext(ctx, "INSERT INTO consumed (enrollment, environment, nonce, command_id, session_expiry, exit_code) VALUES ('e1', 'prod', zeroblob(16), 'c1', 1000, 0)")
	require.NoError(t, err)
	for _, tc := range []struct{ floor, count int }{{1060, 1}, {1061, 0}} {
		_, err = store.db.ExecContext(ctx, "UPDATE state SET signed_floor = ?", tc.floor)
		require.NoError(t, err)
		require.NoError(t, store.transaction(ctx, func(ctx context.Context, c *sql.Conn) error { return prune(ctx, c, int64(tc.floor)) }))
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
	wait, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	_, err = store.Consume(wait, claim)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, conn.Close())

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
	require.ErrorContains(t, err, "store is full")
	assert.False(t, store.CanAdmit(ctx))
	var floor int64
	require.NoError(t, store.db.QueryRow("SELECT signed_floor FROM state").Scan(&floor))
	assert.Equal(t, claim.IssuedAt, floor)
	claim.IssuedAt = 1800000061
	claim.ExpiresAt = claim.IssuedAt + 300
	claim.SessionExpiresAt = claim.ExpiresAt
	store.wall = func() time.Time { return time.Unix(claim.IssuedAt, 0) }
	require.True(t, store.CanAdmit(ctx))
	var retained int
	require.NoError(t, store.db.QueryRow("SELECT count(*) FROM consumed").Scan(&retained))
	assert.Equal(t, maxRows, retained)
	_, err = store.Consume(ctx, claim)
	require.NoError(t, err)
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
			assert.Equal(t, tc.wall+tc.expires-max(tc.wall, tc.issued), deadline.Unix())
			store.wall = func() time.Time { return time.Unix(tc.expires, 0) }
			_, err = store.CheckStart(ctx, deadline, tc.issued, tc.expires)
			assert.ErrorIs(t, err, ErrExpired)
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

func TestStoreSignedFloorAcrossEpochs(t *testing.T) {
	ctx := context.Background()
	epoch := "first"
	tick := time.Duration(0)
	wall := int64(2000)
	store, err := openWithClocks(ctx, filepath.Join(t.TempDir(), "store"), "s1", "prod", false, func() time.Time { return time.Unix(wall, 0) }, func() (string, time.Duration, error) { return epoch, tick, nil })
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	claim := Claim{Enrollment: "e", CommandID: "c", Nonce: make([]byte, 16), IssuedAt: 2061, ExpiresAt: 2300, SessionExpiresAt: 2500}
	_, err = store.Consume(ctx, claim)
	require.ErrorIs(t, err, ErrQuarantine)
	var floor int64
	require.NoError(t, store.db.QueryRow("SELECT signed_floor FROM state").Scan(&floor))
	assert.Zero(t, floor)
	tick = quarantine
	wall = 2001
	_, err = store.Consume(ctx, claim)
	require.ErrorIs(t, err, ErrConsumed)
	epoch = "next"
	tick = 0
	assert.False(t, store.CanAdmit(ctx))
	tick = quarantine
	wall = 2000
	assert.False(t, store.CanAdmit(ctx))
	wall = 2001
	assert.True(t, store.CanAdmit(ctx))
	claim.Nonce[0]++
	claim.IssuedAt = 1950
	claim.ExpiresAt = 2050
	_, err = store.Consume(ctx, claim)
	require.ErrorIs(t, err, ErrExpired)
}

func TestStoreInsertRollbackKeepsSignedEvidence(t *testing.T) {
	ctx := context.Background()
	store, err := openTestStore(ctx, filepath.Join(t.TempDir(), "store"))
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	store.clock = func() (string, time.Duration, error) { return "test-boot", time.Second + quarantine, nil }
	require.True(t, store.CanAdmit(ctx))
	_, err = store.db.Exec("CREATE TRIGGER refuse_insert BEFORE INSERT ON consumed BEGIN SELECT RAISE(ROLLBACK,'insert unavailable'); END")
	require.NoError(t, err)
	claim := Claim{Enrollment: "e", CommandID: "c", Nonce: make([]byte, 16), IssuedAt: 630, ExpiresAt: 900, SessionExpiresAt: 1000}
	_, err = store.Consume(ctx, claim)
	require.ErrorContains(t, err, "insert unavailable")
	var floor, count int64
	require.NoError(t, store.db.QueryRow("SELECT signed_floor,(SELECT count(*) FROM consumed) FROM state").Scan(&floor, &count))
	assert.Equal(t, claim.IssuedAt, floor)
	assert.Zero(t, count)
	assert.False(t, store.CanAdmit(ctx))
	_, err = store.db.Exec("DROP TRIGGER refuse_insert")
	require.NoError(t, err)
	assert.True(t, store.CanAdmit(ctx))
	_, err = store.Consume(ctx, claim)
	require.NoError(t, err)
}

func TestStoreProcessEpochHasOneOwner(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "store")
	epoch := "process:first"
	tick := time.Duration(0)
	clock := func() (string, time.Duration, error) { return epoch, tick, nil }
	first, err := openWithClocks(ctx, path, "s1", "prod", false, time.Now, clock)
	require.NoError(t, err)
	tick = quarantine
	assert.True(t, first.CanAdmit(ctx))
	_, err = openWithClocks(ctx, path, "s1", "prod", false, time.Now, func() (string, time.Duration, error) { return "process:second", 0, nil })
	require.Error(t, err)
	require.NoError(t, first.Close())
	epoch = "process:second"
	tick = 0
	second, err := openWithClocks(ctx, path, "s1", "prod", false, time.Now, clock)
	require.NoError(t, err)
	defer func() { assert.NoError(t, second.Close()) }()
	assert.False(t, second.CanAdmit(ctx))
	tick = quarantine
	assert.True(t, second.CanAdmit(ctx))
}

func TestStoreCommitOwnsTransactionContext(t *testing.T) {
	ctx := context.Background()
	store, err := openTestStore(ctx, filepath.Join(t.TempDir(), "store"))
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	store.clock = func() (string, time.Duration, error) { return "test-boot", time.Second + quarantine, nil }
	for i := range 64 {
		caller, cancel := context.WithCancel(ctx)
		claim := Claim{Enrollment: "e", CommandID: "c", Nonce: make([]byte, 16), IssuedAt: 600, ExpiresAt: 900, SessionExpiresAt: 1200}
		claim.Nonce[0] = byte(i)
		store.commit = func(txCtx context.Context, c *sql.Conn) error {
			cancel()
			assert.NoError(t, txCtx.Err())
			return commitTransaction(txCtx, c)
		}
		_, err = store.Consume(caller, claim)
		cancel()
		require.NoError(t, err)
		var rows int
		require.NoError(t, store.db.QueryRow("SELECT count(*) FROM consumed WHERE nonce=?", claim.Nonce).Scan(&rows))
		require.Equal(t, 1, rows)
	}
}

func TestStoreCheckpointAfterCommitFailure(t *testing.T) {
	ctx := context.Background()
	store, err := openTestStore(ctx, filepath.Join(t.TempDir(), "store"))
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	store.commit = func(context.Context, *sql.Conn) error {
		store.commit = commitTransaction
		return errors.New("storage full")
	}
	claim := Claim{Enrollment: "e", CommandID: "c", Nonce: make([]byte, 16), IssuedAt: 600, ExpiresAt: 900, SessionExpiresAt: 1200}
	_, err = store.Consume(ctx, claim)
	require.ErrorContains(t, err, "storage full")
	var floor, n int64
	require.NoError(t, store.db.QueryRow("SELECT signed_floor,(SELECT count(*) FROM consumed) FROM state").Scan(&floor, &n))
	assert.Equal(t, claim.IssuedAt, floor)
	assert.Zero(t, n)
}

func TestStoreWaitsForAuthenticatedTimeAfterReset(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "nonces.sqlite3")
	var elapsed time.Duration
	wall := time.Unix(1000, 0)
	var sample *serverTimeSample
	open := func() *Store {
		s, err := openStore(ctx, path, "s1", "prod", false, func() time.Time { return wall },
			func() (string, time.Duration, error) { return "boot", elapsed, nil },
			func() *serverTimeSample { return sample })
		require.NoError(t, err)
		return s
	}
	s := open()
	elapsed = quarantine
	require.False(t, s.CanAdmit(ctx))
	sample = &serverTimeSample{epoch: "boot", sentAt: elapsed, unix: 1000}
	require.True(t, s.CanAdmit(ctx))
	claim := Claim{Enrollment: "e", CommandID: "c", Nonce: make([]byte, 16), IssuedAt: 1000, ExpiresAt: 1200, SessionExpiresAt: 2000}
	_, err := s.Consume(ctx, claim)
	require.NoError(t, err)
	require.NoError(t, s.Close())
	require.NoError(t, os.Truncate(path, 0))
	elapsed++
	s = open()
	defer func() { assert.NoError(t, s.Close()) }()
	elapsed++
	sample = &serverTimeSample{epoch: "boot", sentAt: elapsed, unix: 1001}
	elapsed += quarantine
	require.False(t, s.CanAdmit(ctx))
	sample = &serverTimeSample{epoch: "boot", sentAt: elapsed, unix: 1300}
	wall = time.Unix(1260, 0)
	require.True(t, s.CanAdmit(ctx))
	wall = time.Unix(1000, 0)
	_, err = s.Consume(ctx, claim)
	require.ErrorIs(t, err, ErrClock)
	assert.False(t, s.CanAdmit(ctx))
}

func TestStoreExclusiveOwnershipPreservesConsumedNonce(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "store")
	first, err := openTestStore(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, first.Close()) })
	first.clock = func() (string, time.Duration, error) { return "test-boot", time.Second + quarantine, nil }
	claim := Claim{Enrollment: "e", CommandID: "c", Nonce: make([]byte, 16), IssuedAt: 600, ExpiresAt: 800, SessionExpiresAt: 1000}
	_, err = first.Consume(ctx, claim)
	require.NoError(t, err)
	second, err := openTestStore(ctx, path)
	if second != nil {
		require.NoError(t, second.Close())
	}
	require.Error(t, err)
	require.NoError(t, first.Close())
	second, err = openTestStore(ctx, path)
	require.NoError(t, err)
	defer func() { assert.NoError(t, second.Close()) }()
	_, err = second.Consume(ctx, claim)
	assert.ErrorIs(t, err, ErrConsumed)
}

func TestServerTimeRequestSentBeforeDeadlineCannotEndWait(t *testing.T) {
	ctx := t.Context()
	var uptime time.Duration
	clock := func() (string, time.Duration, error) { return "boot", uptime, nil }
	store, err := openStore(ctx, filepath.Join(t.TempDir(), "store"), "s1", "prod", false,
		func() time.Time { return time.Unix(1300, 0) }, clock, observedServerTime.Load)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()); observedServerTime.Store(nil) })
	uptime = quarantine - time.Second
	oldRequest := serverTimeRequest("s1", "prod", clock)
	uptime = quarantine
	oldRequest(time.Unix(1050, 0))
	assert.False(t, store.CanAdmit(ctx))
	laterRequest := serverTimeRequest("s1", "prod", clock)
	laterRequest(time.Unix(1300, 0))
	require.True(t, store.CanAdmit(ctx))
	_, err = store.Consume(ctx, Claim{Enrollment: "e", CommandID: "c", Nonce: make([]byte, 16), IssuedAt: 1000, ExpiresAt: 1200, SessionExpiresAt: 1600})
	assert.ErrorIs(t, err, ErrExpired)
}

func TestFutureServerTimeLeavesStoreQuarantined(t *testing.T) {
	ctx := t.Context()
	wall := time.Unix(1000, 0)
	var tick time.Duration
	var sample *serverTimeSample
	store, err := openStore(ctx, filepath.Join(t.TempDir(), "store"), "s1", "prod", false,
		func() time.Time { return wall }, func() (string, time.Duration, error) { return "boot", tick, nil },
		func() *serverTimeSample { return sample })
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	tick = quarantine
	sample = &serverTimeSample{epoch: "boot", sentAt: tick, unix: wall.Add(24 * time.Hour).Unix()}
	assert.False(t, store.CanAdmit(ctx))
	assert.Zero(t, store.LatestFloor())
	tick++
	sample = &serverTimeSample{epoch: "boot", sentAt: tick, unix: wall.Unix()}
	assert.True(t, store.CanAdmit(ctx))
}

func TestLateResponseKeepsNewerRequestSample(t *testing.T) {
	t.Cleanup(func() { observedServerTime.Store(nil) })
	var tick time.Duration
	clock := func() (string, time.Duration, error) { return "boot", tick, nil }
	early := serverTimeRequest("s1", "prod", clock)
	tick++
	late := serverTimeRequest("s1", "prod", clock)
	late(time.Unix(1001, 0))
	early(time.Unix(1000, 0))
	assert.EqualValues(t, 1001, observedServerTime.Load().unix)
}
