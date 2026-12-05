// Package planstep persists one-use admission and clock evidence.
package planstep

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	_ "github.com/glebarez/go-sqlite"
)

const (
	quarantine   = 360 * time.Second
	skew         = int64(60)
	maxRows      = 65536
	maxFileBytes = 16 << 20
)

var (
	ErrConsumed      = errors.New("already consumed, outcome uncertain")
	ErrNonceConflict = errors.New("plan_step nonce belongs to another command")
	ErrQuarantine    = errors.New("plan_step store is quarantined")
	ErrClock         = errors.New("plan_step clock check failed")
	ErrExpired       = errors.New("plan_step grant has expired")
	errStoreState    = errors.New("invalid plan_step store state")
)

type Store struct {
	initialized  bool
	latestFloor  atomic.Int64
	awaitingTime atomic.Bool
	serverTime   func() *serverTimeSample
	commit       func(context.Context, *sql.Conn) error
	path         string
	file         os.FileInfo
	db           *sql.DB
	server       string
	environment  string
	wall         func() time.Time
	clock        func() (string, time.Duration, error)
}

type Claim struct {
	Enrollment       string
	Nonce            []byte
	CommandID        string
	IssuedAt         int64
	ExpiresAt        int64
	SessionExpiresAt int64
}

type state struct {
	Version     int
	Server      string
	Environment string
	Epoch       string
	AnchorBoot  int64
	AdmitAfter  int64
	Floor       int64
}

var processStart = time.Now()
var processEpoch, processEpochError = func() (string, error) {
	var id [16]byte
	_, err := rand.Read(id[:])
	return "process:" + hex.EncodeToString(id[:]), err
}()

func processClock() (string, time.Duration, error) {
	return processEpoch, time.Since(processStart), processEpochError
}

func Open(ctx context.Context, path, server, environment string, replacement bool) (*Store, error) {
	clock := bootClock
	if epoch, _, err := clock(); err != nil || epoch == "" {
		clock = processClock
	}
	return openStore(ctx, path, server, environment, replacement, time.Now, clock, func() *serverTimeSample {
		sample := observedServerTime.Load()
		if sample != nil && sample.server == server && sample.environment == environment {
			return sample
		}
		return nil
	})
}

// OpenWithClocks opens a store with fixture clocks and returns its connection pool for test assertions.
func OpenWithClocks(ctx context.Context, path, server, environment string, replacement bool, wall func() time.Time, clock func() (string, time.Duration, error)) (*Store, *sql.DB, error) {
	store, err := openWithClocks(ctx, path, server, environment, replacement, wall, clock)
	if err != nil {
		return nil, nil, err
	}
	return store, store.db, nil
}

func openWithClocks(ctx context.Context, path, server, environment string, replacement bool, wall func() time.Time, clock func() (string, time.Duration, error)) (*Store, error) {
	return openStore(ctx, path, server, environment, replacement, wall, clock, nil)
}

type serverTimeSample struct {
	server      string
	environment string
	epoch       string
	sentAt      time.Duration
	unix        int64
}

var observedServerTime atomic.Pointer[serverTimeSample]

// ServerTimeRequest captures the boot clock before a request is sent.
func ServerTimeRequest(server, environment string) func(time.Time) {
	return serverTimeRequest(server, environment, bootClock)
}

func serverTimeRequest(server, environment string, clock func() (string, time.Duration, error)) func(time.Time) {
	epoch, elapsed, err := clock()
	if err != nil || epoch == "" {
		epoch, elapsed, err = processClock()
	}
	return func(date time.Time) {
		if err == nil && date.Unix() > 0 {
			sample := &serverTimeSample{server: server, environment: environment, epoch: epoch, sentAt: elapsed, unix: date.Unix()}
			for {
				current := observedServerTime.Load()
				if current != nil && current.server == server && current.environment == environment &&
					current.epoch == epoch && current.sentAt >= elapsed {
					return
				}
				if observedServerTime.CompareAndSwap(current, sample) {
					return
				}
			}
		}
	}
}

func openStore(ctx context.Context, path, server, environment string, replacement bool, wall func() time.Time, clock func() (string, time.Duration, error), serverTime func() *serverTimeSample) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(abs, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	created := err == nil
	if created {
		if err := file.Close(); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFileBytes {
		return nil, errStoreState
	}
	sqlitePath := filepath.ToSlash(abs)
	if !strings.HasPrefix(sqlitePath, "/") {
		// Three slashes preserve a Windows drive path as a path, not a URI host.
		sqlitePath = "/" + sqlitePath
	}
	pathURL := url.URL{Scheme: "file", Path: sqlitePath}
	dsn := pathURL.String() + "?mode=rw&_pragma=busy_timeout(1500)&_pragma=synchronous(EXTRA)&_pragma=locking_mode(EXCLUSIVE)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	store := &Store{
		path: abs, file: info, db: db, server: server, environment: environment,
		wall: wall, clock: clock, serverTime: serverTime, commit: commitTransaction,
	}
	if err := store.initialize(ctx, replacement); err != nil {
		_ = db.Close()
		return nil, err
	}
	store.initialized = true
	return store, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) initialize(ctx context.Context, replacement bool) error {
	return s.transaction(ctx, func(ctx context.Context, conn *sql.Conn) error {
		var tables int
		if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master").Scan(&tables); err != nil {
			return err
		}
		if tables != 0 {
			var integrity string
			if err := conn.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&integrity); err != nil {
				return err
			}
			if integrity != "ok" {
				return errStoreState
			}
			st, err := s.readState(ctx, conn)
			if err == nil && !replacement {
				if _, err := s.refreshEpoch(ctx, conn, &st); err != nil {
					return err
				}
				return prune(ctx, conn, st.Floor)
			}
			if err != nil && !errors.Is(err, errBinding) {
				return err
			}
		}
		if s.server == "" || s.environment == "" {
			return errStoreState
		}
		epoch, elapsed, err := s.clock()
		if err != nil {
			return err
		}
		if epoch == "" || elapsed < 0 || elapsed > time.Duration(1<<63-1)-quarantine {
			return errStoreState
		}
		s.awaitingTime.Store(s.serverTime != nil)
		if tables != 0 {
			_, err := conn.ExecContext(ctx, "UPDATE state SET version = 1, server = ?, environment = ?, epoch = ?, anchor_boot = ?, admit_after = ? WHERE id = 1",
				s.server, s.environment, epoch, int64(elapsed), int64(elapsed+quarantine))
			return err
		}
		if _, err := conn.ExecContext(ctx, `
				CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id = 1),
					version INTEGER NOT NULL, server TEXT NOT NULL, environment TEXT NOT NULL,
					epoch TEXT NOT NULL, anchor_boot INTEGER NOT NULL,
					admit_after INTEGER NOT NULL,
					signed_floor INTEGER NOT NULL);
				CREATE TABLE consumed (enrollment TEXT NOT NULL, environment TEXT NOT NULL,
					nonce BLOB NOT NULL, command_id TEXT NOT NULL,
					session_expiry INTEGER NOT NULL, exit_code INTEGER,
					PRIMARY KEY(enrollment, environment, nonce)) WITHOUT ROWID;
				CREATE INDEX consumed_expiry ON consumed(session_expiry);
			`); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, "INSERT INTO state VALUES (1, 1, ?, ?, ?, ?, ?, 0)",
			s.server, s.environment, epoch, int64(elapsed), int64(elapsed+quarantine))
		return err
	})
}

func (s *Store) Consume(ctx context.Context, claim Claim) (time.Time, error) {
	if claim.Enrollment == "" || len(claim.Nonce) != 16 || claim.CommandID == "" ||
		claim.IssuedAt < 0 || claim.ExpiresAt <= claim.IssuedAt ||
		claim.SessionExpiresAt < claim.ExpiresAt || claim.SessionExpiresAt > 1<<53 ||
		claim.ExpiresAt-claim.IssuedAt > 300 {
		return time.Time{}, errors.New("invalid plan_step claim")
	}
	var checkpointNeeded bool
	var deadline time.Time
	var refusal error
	err := s.transaction(ctx, func(ctx context.Context, conn *sql.Conn) error {
		st, err := s.observe(ctx, conn, claim)
		if err != nil {
			return err
		}
		if err := s.checkReplay(ctx, conn, claim); err != nil {
			if errors.Is(err, ErrConsumed) || errors.Is(err, ErrNonceConflict) {
				refusal = err
				return nil
			}
			return err
		}
		// Once attribution can have been pruned, an expired delivery has no reportable outcome.
		if claim.SessionExpiresAt < st.Floor-skew {
			refusal = errUnattributed
			return nil
		}
		quarantined, err := s.refreshEpoch(ctx, conn, &st)
		if err != nil {
			return err
		}
		now := s.wall()
		wall := now.Unix()
		expiryClock := max(wall, st.Floor)
		switch {
		case quarantined:
			refusal = ErrQuarantine
		case wall < max(st.Floor, claim.IssuedAt)-skew:
			refusal = ErrClock
		case expiryClock >= claim.ExpiresAt:
			refusal = ErrExpired
		}
		var count int
		if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM consumed").Scan(&count); err != nil {
			return err
		}
		if count >= maxRows {
			refusal = errFull
			return nil
		}
		checkpointNeeded = true
		if _, err := conn.ExecContext(ctx, "INSERT INTO consumed (enrollment, environment, nonce, command_id, session_expiry) VALUES (?, ?, ?, ?, ?)",
			claim.Enrollment, s.environment, claim.Nonce, claim.CommandID, claim.SessionExpiresAt); err != nil {
			return err
		}
		if refusal != nil {
			return nil
		}
		deadline = now.Add(time.Duration(claim.ExpiresAt-expiryClock)*time.Second -
			time.Duration(now.Nanosecond()))
		return nil
	})
	if err != nil {
		if checkpointNeeded {
			// SQLITE_FULL can roll back the whole insert transaction. Checkpoint
			// the signed evidence separately when storage still permits that write.
			if checkpointErr := s.transaction(ctx, func(ctx context.Context, conn *sql.Conn) error { _, e := s.observe(ctx, conn, claim); return e }); checkpointErr != nil {
				return time.Time{}, errors.Join(err, checkpointErr)
			}
		}
		return time.Time{}, err
	}
	return deadline, refusal
}

var errBinding = errors.New("plan_step store binding changed")
var errFull = errors.New("plan_step store is full")
var errUnattributed = errors.New("plan_step attribution expired")

func (s *Store) observe(ctx context.Context, conn *sql.Conn, claim Claim) (state, error) {
	st, err := s.readState(ctx, conn)
	if err != nil {
		return st, err
	}
	if _, err := s.refreshEpoch(ctx, conn, &st); err != nil {
		return st, err
	}
	if claim.IssuedAt > st.Floor && claim.IssuedAt <= s.wall().Unix()+skew {
		st.Floor = claim.IssuedAt
		if _, err = conn.ExecContext(ctx, "UPDATE state SET signed_floor=? WHERE id=1", st.Floor); err != nil {
			return st, err
		}
	}
	s.noteFloor(st.Floor)
	return st, prune(ctx, conn, st.Floor)
}

func (s *Store) checkReplay(ctx context.Context, q *sql.Conn, claim Claim) error {
	var commandID string
	err := q.QueryRowContext(ctx, "SELECT command_id FROM consumed WHERE enrollment = ? AND environment = ? AND nonce = ?",
		claim.Enrollment, s.environment, claim.Nonce).Scan(&commandID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if commandID == claim.CommandID {
		return ErrConsumed
	}
	return ErrNonceConflict
}

// RecordExit records the finished command's exit code once.
func (s *Store) RecordExit(ctx context.Context, claim Claim, exitCode int) error {
	return s.transactionWithDeadline(ctx, true, func(ctx context.Context, conn *sql.Conn) error {
		if _, err := s.readState(ctx, conn); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, `UPDATE consumed SET exit_code = ?
			WHERE enrollment = ? AND environment = ? AND nonce = ? AND command_id = ? AND exit_code IS NULL`,
			exitCode, claim.Enrollment, s.environment, claim.Nonce, claim.CommandID)
		return err
	})
}

// LatestFloor reports the newest verified floor observed by this store handle.
func (s *Store) LatestFloor() int64 { return s.latestFloor.Load() }

// AwaitingServerTime reports whether readiness needs another server response.
func (s *Store) AwaitingServerTime() bool { return s.awaitingTime.Load() }

// CheckLatestFloor revalidates clock evidence without waiting on SQLite.
func (s *Store) CheckLatestFloor(now, expiry int64) error {
	floor := s.LatestFloor()
	if floor >= expiry {
		return ErrExpired
	}
	if now < floor-skew {
		return ErrClock
	}
	return nil
}

func (s *Store) noteFloor(floor int64) {
	for previous := s.latestFloor.Load(); floor > previous; previous = s.latestFloor.Load() {
		if s.latestFloor.CompareAndSwap(previous, floor) {
			return
		}
	}
}

// CheckStart rechecks time and persisted state without extending the grant.
// The caller completes this database check before taking the Work Session start guard.
func (s *Store) CheckStart(ctx context.Context, deadline time.Time, issuedAt, expiresAt int64) (int64, error) {
	var earliest int64
	var refusal error
	err := s.transaction(ctx, func(ctx context.Context, conn *sql.Conn) error {
		st, err := s.readState(ctx, conn)
		if err != nil {
			return err
		}
		quarantined, err := s.refreshEpoch(ctx, conn, &st)
		if err != nil {
			return err
		}
		if quarantined {
			refusal = ErrQuarantine
			return nil
		}
		now := s.wall()
		earliest = max(st.Floor, issuedAt) - skew
		switch {
		case now.Unix() < earliest:
			refusal = ErrClock
		case !now.Before(deadline) || max(now.Unix(), st.Floor) >= expiresAt:
			refusal = ErrExpired
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if refusal != nil {
		return 0, refusal
	}
	now := s.wall()
	if !now.Before(deadline) || now.Unix() >= expiresAt {
		return 0, ErrExpired
	}
	return earliest, ctx.Err()
}

// CanAdmit reports whether the store's quarantine and clock allow admission.
// Individual grants still go through Consume.
func (s *Store) CanAdmit(ctx context.Context) bool {
	var ready bool
	err := s.transaction(ctx, func(ctx context.Context, conn *sql.Conn) error {
		st, err := s.readState(ctx, conn)
		if err != nil {
			return err
		}
		quarantined, err := s.refreshEpoch(ctx, conn, &st)
		if err != nil {
			return err
		}
		now := s.wall().Unix()
		if quarantined || now < st.Floor-skew {
			return nil
		}
		var count int
		if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM consumed WHERE session_expiry >= ?", max(now, st.Floor)-skew).Scan(&count); err != nil {
			return err
		}
		if count >= maxRows {
			return nil
		}

		// The empty enrollment is reserved for this transactional write probe.
		if _, err := conn.ExecContext(ctx, "INSERT INTO consumed VALUES ('', '', zeroblob(16), '', 0, NULL)"); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "DELETE FROM consumed WHERE enrollment=''"); err != nil {
			return err
		}
		ready = true
		return nil
	})
	return err == nil && ready
}

func (s *Store) readState(ctx context.Context, conn *sql.Conn) (state, error) {
	var st state
	err := conn.QueryRowContext(ctx, "SELECT version, server, environment, epoch, anchor_boot, admit_after, signed_floor FROM state WHERE id = 1").
		Scan(&st.Version, &st.Server, &st.Environment, &st.Epoch, &st.AnchorBoot, &st.AdmitAfter, &st.Floor)
	if err != nil {
		return state{}, err
	}
	if (st.Version != 1 && st.Version != 2) || st.Server == "" || st.Environment == "" ||
		st.Epoch == "" ||
		st.AnchorBoot < 0 || st.AnchorBoot > 1<<63-1-int64(quarantine) || st.AdmitAfter != st.AnchorBoot+int64(quarantine) ||
		st.Floor < 0 || st.Floor > 1<<53 {
		return state{}, errStoreState
	}
	if st.Server != s.server || st.Environment != s.environment {
		return state{}, errBinding
	}
	return st, nil
}

func (s *Store) refreshEpoch(ctx context.Context, conn *sql.Conn, st *state) (bool, error) {
	epoch, elapsed, err := s.clock()
	if err != nil {
		return true, err
	}
	if epoch == "" || elapsed < 0 || elapsed > time.Duration(1<<63-1)-quarantine {
		return true, errStoreState
	}
	if epoch != st.Epoch || elapsed < time.Duration(st.AnchorBoot) {
		// A changed boot epoch intentionally starts a fresh quarantine to defend
		// against rollback. Elapsed time from the old epoch cannot prove readiness.
		_, err := conn.ExecContext(ctx, "UPDATE state SET version = 1, epoch = ?, anchor_boot = ?, admit_after = ? WHERE id = 1",
			epoch, int64(elapsed), int64(elapsed+quarantine))
		if err != nil {
			return true, err
		}
		s.awaitingTime.Store(s.serverTime != nil)
		st.Version, st.Epoch, st.AnchorBoot, st.AdmitAfter = 1, epoch, int64(elapsed), int64(elapsed+quarantine)
		return true, nil
	}
	if s.serverTime != nil && st.Version == 1 {
		s.awaitingTime.Store(true)
		sample := s.serverTime()
		if sample == nil || sample.epoch != epoch || sample.sentAt <= time.Duration(st.AnchorBoot) || sample.sentAt > elapsed || sample.unix > s.wall().Unix()+skew {
			return true, nil
		}
		st.Floor = max(st.Floor, sample.unix)
		// A sample taken during quarantine raises the floor. Readiness also
		// needs a sample at or after the deadline.
		if sample.sentAt >= time.Duration(st.AdmitAfter) {
			st.Version = 2
		}
		if _, err := conn.ExecContext(ctx, "UPDATE state SET version = ?, signed_floor = ? WHERE id = 1", st.Version, st.Floor); err != nil {
			return true, err
		}
		s.noteFloor(st.Floor)
		s.awaitingTime.Store(st.Version == 1)
		return st.Version == 1, nil
	}
	return elapsed < time.Duration(st.AdmitAfter), nil
}

func prune(ctx context.Context, conn *sql.Conn, floor int64) error {
	_, err := conn.ExecContext(ctx, "DELETE FROM consumed WHERE session_expiry < ?", floor-skew)
	return err
}

// Current reports whether this handle still names the configured store.
func (s *Store) Current() bool { return s.checkIdentity() == nil }

func (s *Store) checkIdentity() error {
	current, err := os.Lstat(s.path)
	if err != nil {
		return err
	}
	if !os.SameFile(s.file, current) || current.Size() > maxFileBytes || (s.initialized && current.Size() == 0) {
		return errStoreState
	}
	return nil
}

func (s *Store) transaction(ctx context.Context, operation func(context.Context, *sql.Conn) error) error {
	return s.transactionWithDeadline(ctx, false, operation)
}

func (s *Store) transactionWithDeadline(ctx context.Context, keepDeadline bool, operation func(context.Context, *sql.Conn) error) error {
	if err := s.checkIdentity(); err != nil {
		return err
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	// The caller bounds connection acquisition. Once acquired, SQLite's busy
	// timeout bounds lock waits and every statement runs to completion.
	if !keepDeadline {
		ctx = context.WithoutCancel(ctx)
	}
	var journal string
	if err := conn.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil {
		return err
	}
	if journal != "delete" {
		return fmt.Errorf("%w: unexpected journal mode", errStoreState)
	}
	var pageSize, maxPages int
	if err := conn.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		return err
	}
	if pageSize <= 0 || pageSize > maxFileBytes {
		return errStoreState
	}
	if err := conn.QueryRowContext(ctx, fmt.Sprintf("PRAGMA max_page_count = %d", maxFileBytes/pageSize)).Scan(&maxPages); err != nil {
		return err
	}
	if maxPages > maxFileBytes/pageSize {
		return errStoreState
	}
	if _, err := conn.ExecContext(ctx, "BEGIN EXCLUSIVE"); err != nil {
		return err
	}
	defer func() { _, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK") }()
	if err := operation(ctx, conn); err != nil {
		return err
	}
	if err := s.commit(ctx, conn); err != nil {
		return err
	}
	return s.checkIdentity()
}

func commitTransaction(ctx context.Context, conn *sql.Conn) error {
	_, err := conn.ExecContext(ctx, "COMMIT")
	return err
}
