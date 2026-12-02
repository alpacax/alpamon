// Package planstep persists one-use admission and clock evidence.
package planstep

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
	ErrConsumed   = errors.New("already consumed, outcome uncertain")
	ErrQuarantine = errors.New("plan_step store is quarantined")
	ErrClock      = errors.New("plan_step clock check failed")
	ErrExpired    = errors.New("plan_step grant has expired")
	errStoreState = errors.New("invalid plan_step store state")
)

type Store struct {
	commit      func(context.Context, *sql.Conn) error
	path        string
	file        os.FileInfo
	db          *sql.DB
	server      string
	environment string
	wall        func() time.Time
	clock       func() (string, time.Duration, error)
}

type Claim struct {
	Enrollment string
	Nonce      []byte
	IssuedAt   int64
	ExpiresAt  int64
}

type state struct {
	Version        int
	Server         string
	Environment    string
	Epoch          string
	AdmitAfter     int64
	Highest        int64
	Floor          int64
	ClockViolation bool
}

func Open(ctx context.Context, path, server, environment string) (*Store, error) {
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
	if !info.Mode().IsRegular() || info.Size() > maxFileBytes || (!created && info.Size() == 0) {
		return nil, errStoreState
	}
	sqlitePath := filepath.ToSlash(abs)
	if !strings.HasPrefix(sqlitePath, "/") {
		// Three slashes preserve a Windows drive path as a path, not a URI host.
		sqlitePath = "/" + sqlitePath
	}
	pathURL := url.URL{Scheme: "file", Path: sqlitePath}
	db, err := sql.Open("sqlite", pathURL.String()+"?mode=rw&_pragma=busy_timeout(1500)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, err
	}
	store := &Store{
		path: abs, file: info, db: db, server: server, environment: environment,
		wall: time.Now, clock: bootClock, commit: commitTransaction,
	}
	if err := store.initialize(ctx, created); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) initialize(ctx context.Context, created bool) error {
	return s.transaction(ctx, func(conn *sql.Conn) error {
		if created {
			epoch, elapsed, err := s.clock()
			if err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, `
				CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id = 1),
					version INTEGER NOT NULL, server TEXT NOT NULL, environment TEXT NOT NULL,
					epoch TEXT NOT NULL, admit_after INTEGER NOT NULL,
					highest INTEGER NOT NULL, floor INTEGER NOT NULL, clock_violation INTEGER NOT NULL);
				CREATE TABLE consumed (enrollment TEXT NOT NULL, environment TEXT NOT NULL,
					nonce BLOB NOT NULL, expiry INTEGER NOT NULL,
					PRIMARY KEY(enrollment, environment, nonce)) WITHOUT ROWID;
				CREATE INDEX consumed_expiry ON consumed(expiry);
			`); err != nil {
				return err
			}
			_, err = conn.ExecContext(ctx, "INSERT INTO state VALUES (1, 1, ?, ?, ?, ?, 0, 0, 0)",
				s.server, s.environment, epoch, int64(elapsed+quarantine))
			return err
		}
		var integrity string
		if err := conn.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&integrity); err != nil {
			return err
		}
		if integrity != "ok" {
			return errStoreState
		}
		st, err := s.readState(ctx, conn)
		if err != nil {
			return err
		}
		if _, _, err := s.refreshEpoch(ctx, conn, st); err != nil {
			return err
		}
		return prune(ctx, conn, st.Floor)
	})
}

func (s *Store) Consume(ctx context.Context, claim Claim) (time.Time, error) {
	if claim.Enrollment == "" || len(claim.Nonce) != 16 ||
		claim.IssuedAt < 0 || claim.ExpiresAt <= claim.IssuedAt ||
		claim.ExpiresAt > 1<<53 || claim.ExpiresAt-claim.IssuedAt > 300 {
		return time.Time{}, errors.New("invalid plan_step claim")
	}
	var deadline time.Time
	var refusal error
	err := s.transaction(ctx, func(conn *sql.Conn) error {
		st, err := s.readState(ctx, conn)
		if err != nil {
			return err
		}
		quarantined, _, err := s.refreshEpoch(ctx, conn, st)
		if err != nil {
			return err
		}
		if quarantined {
			refusal = ErrQuarantine
			return nil
		}
		now := s.wall()
		wall := now.Unix()
		if st.ClockViolation || wall < st.Floor {
			refusal = ErrClock
			_, err := conn.ExecContext(ctx, "UPDATE state SET clock_violation = 1 WHERE id = 1")
			return err
		}
		if wall < max(st.Highest, claim.IssuedAt)-skew {
			refusal = ErrClock
			return nil
		}
		st.Highest = max(st.Highest, claim.IssuedAt)
		st.Floor = max(st.Floor, min(wall, st.Highest+skew))
		if _, err := conn.ExecContext(ctx, "UPDATE state SET highest = ?, floor = ? WHERE id = 1", st.Highest, st.Floor); err != nil {
			return err
		}
		if err := prune(ctx, conn, st.Floor); err != nil {
			return err
		}
		if wall >= claim.ExpiresAt {
			refusal = ErrExpired
			return nil
		}
		var exists bool
		var count int
		if err := conn.QueryRowContext(ctx, `
			SELECT EXISTS(SELECT 1 FROM consumed WHERE enrollment = ? AND environment = ? AND nonce = ?),
			       (SELECT count(*) FROM consumed)
		`, claim.Enrollment, s.environment, claim.Nonce).Scan(&exists, &count); err != nil {
			return err
		}
		if exists {
			refusal = ErrConsumed
			return nil
		}
		if count >= maxRows {
			refusal = errors.New("plan_step store is full")
			return nil
		}
		result, err := conn.ExecContext(ctx, "INSERT INTO consumed VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
			claim.Enrollment, s.environment, claim.Nonce, claim.ExpiresAt)
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			refusal = ErrConsumed
			return nil
		}
		deadline = now.Add(time.Duration(claim.ExpiresAt-wall)*time.Second -
			time.Duration(now.Nanosecond()))
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}
	return deadline, refusal
}

// CheckStart rechecks time and persisted state without extending the grant.
// The caller holds the Work Session start guard across this check and Start.
func (s *Store) CheckStart(ctx context.Context, deadline time.Time, issuedAt, expiresAt int64) error {
	var refusal error
	err := s.transaction(ctx, func(conn *sql.Conn) error {
		st, err := s.readState(ctx, conn)
		if err != nil {
			return err
		}
		quarantined, _, err := s.refreshEpoch(ctx, conn, st)
		if err != nil {
			return err
		}
		if quarantined {
			refusal = ErrQuarantine
			return nil
		}
		now := s.wall()
		switch {
		case st.ClockViolation || now.Unix() < st.Floor:
			refusal = ErrClock
			_, err := conn.ExecContext(ctx, "UPDATE state SET clock_violation = 1 WHERE id = 1")
			return err
		case now.Unix() < max(st.Highest, issuedAt)-skew:
			refusal = ErrClock
		case !now.Before(deadline) || now.Unix() >= expiresAt:
			refusal = ErrExpired
		}
		return nil
	})
	if err != nil {
		return err
	}
	if refusal != nil {
		return refusal
	}
	now := s.wall()
	if !now.Before(deadline) || now.Unix() >= expiresAt {
		return ErrExpired
	}
	return ctx.Err()
}

// CanAdmit reports whether the store's quarantine and clock allow admission.
// Individual grants still go through Consume.
func (s *Store) CanAdmit(ctx context.Context) bool {
	var ready bool
	err := s.transaction(ctx, func(conn *sql.Conn) error {
		st, err := s.readState(ctx, conn)
		if err != nil {
			return err
		}
		quarantined, _, err := s.refreshEpoch(ctx, conn, st)
		if err != nil {
			return err
		}
		now := s.wall().Unix()
		ready = !quarantined && !st.ClockViolation && now >= st.Floor && now >= st.Highest-skew
		return nil
	})
	return err == nil && ready
}

// Prune removes rows whose retention period is over according to the durable
// floor. This operation never advances the floor from wall-clock time alone.
func (s *Store) Prune(ctx context.Context) error {
	return s.transaction(ctx, func(conn *sql.Conn) error {
		st, err := s.readState(ctx, conn)
		if err != nil {
			return err
		}
		return prune(ctx, conn, st.Floor)
	})
}

func (s *Store) readState(ctx context.Context, conn *sql.Conn) (state, error) {
	var st state
	err := conn.QueryRowContext(ctx, "SELECT version, server, environment, epoch, admit_after, highest, floor, clock_violation FROM state WHERE id = 1").
		Scan(&st.Version, &st.Server, &st.Environment, &st.Epoch, &st.AdmitAfter, &st.Highest, &st.Floor, &st.ClockViolation)
	if err != nil {
		return state{}, err
	}
	if st.Version != 1 || st.Server == "" || st.Server != s.server || st.Environment == "" ||
		st.Environment != s.environment || st.Epoch == "" || st.AdmitAfter < int64(quarantine) ||
		st.Highest < 0 || st.Highest > 1<<53 || st.Floor < 0 || st.Floor > st.Highest+skew {
		return state{}, errStoreState
	}
	return st, nil
}

func (s *Store) refreshEpoch(ctx context.Context, conn *sql.Conn, st state) (bool, time.Duration, error) {
	epoch, elapsed, err := s.clock()
	if err != nil {
		return true, 0, err
	}
	if epoch != st.Epoch || elapsed < time.Duration(st.AdmitAfter)-quarantine {
		// A changed boot epoch intentionally starts a fresh quarantine to defend
		// against rollback. Elapsed time from the old epoch cannot prove readiness.
		_, err := conn.ExecContext(ctx, "UPDATE state SET epoch = ?, admit_after = ? WHERE id = 1",
			epoch, int64(elapsed+quarantine))
		return true, elapsed, err
	}
	return elapsed < time.Duration(st.AdmitAfter), elapsed, nil
}

func prune(ctx context.Context, conn *sql.Conn, floor int64) error {
	_, err := conn.ExecContext(ctx, "DELETE FROM consumed WHERE expiry < ?", floor-skew)
	return err
}

func (s *Store) checkIdentity() error {
	current, err := os.Lstat(s.path)
	if err != nil {
		return err
	}
	if !os.SameFile(s.file, current) || current.Size() > maxFileBytes {
		return errStoreState
	}
	return nil
}

func (s *Store) transaction(ctx context.Context, operation func(*sql.Conn) error) error {
	if err := s.checkIdentity(); err != nil {
		return err
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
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
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	defer func() { _, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK") }()
	if err := operation(conn); err != nil {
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
