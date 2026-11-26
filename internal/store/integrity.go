package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"time"
)

// Open-time integrity checking.
//
// Open always runs PRAGMA quick_check before the database is used, except
// when the previous shutdown was provably clean and the file is large. A
// clean shutdown is recorded by Close in a reserved setting (the lineage and
// boot epoch of that session) and only when this session's own integrity
// check passed; Open treats the shutdown as clean only if that marker
// matches the database's lineage and epoch, no WAL content was left behind,
// and the file size equals the header's page count times the page size (a
// truncated or extended file fails that). Open deletes the marker in the
// same transaction that advances the boot epoch, so a crash later in this
// session is never mistaken for a clean shutdown.
//
// After a clean shutdown of a database larger than blockingCheckBytes the
// quick_check runs in the background after Open returns. Fail closed: if it
// reports anything but "ok", every later write is refused with ErrCorrupt,
// MaintStatus.Integrity is IntegrityFailed, and an audit row
// "store.integrity" (detail "quick_check=failed") is attempted. If the check
// cannot run at all (an error that is not a result, such as a transient
// open failure or SQLITE_BUSY), it is retried up to bgCheckAttempts times
// with a growing pause; if every attempt errs, writes are refused the same
// way but the state is IntegrityCheckError and the audit detail is
// "quick_check=error", so an operator can tell an unrunnable check from a
// failed one. An error SQLite classifies as corruption is a failure, never
// retried. Until it finishes, reads are served
// from a database that has not yet been checked by this process; the
// engine's writes go ahead (SQLite still verifies every page it touches
// with cell_size_check). After an unclean shutdown, or for a small file,
// the check blocks Open exactly as before.
//
// Not guaranteed: the marker does not protect against someone who can
// write the data directory (out of scope for the store, see SQLite). While
// a background check runs it holds a read snapshot, so the WAL cannot be
// checkpointed past it and grows with ingest until the check ends.

// IntegrityState is the state of this process's integrity check.
type IntegrityState string

const (
	IntegrityVerified   IntegrityState = "verified"    // quick_check passed (at Open or in the background)
	IntegrityChecking   IntegrityState = "checking"    // background quick_check running
	IntegrityFailed     IntegrityState = "failed"      // background quick_check failed: writes refused
	IntegrityUnverified IntegrityState = "unverified"  // background check cancelled by Close
	IntegrityCheckError IntegrityState = "check_error" // background check could not run (every attempt erred): writes refused
)

// bgCheckAttempts bounds the background check's attempts on errors that are
// not results; bgCheckPause is the pause before the second attempt
// (doubled before each later one).
const bgCheckAttempts = 3

var bgCheckPause = 2 * time.Second

// blockingCheckBytes: databases up to this size are always checked before
// Open returns (quick_check takes well under a second there).
var blockingCheckBytes int64 = 256 << 20

// quickCheckHook, set only by tests, replaces the background check's
// result.
var quickCheckHook func(ctx context.Context) (string, error)

// cleanMarker reports whether the previous session closed cleanly (see
// above). walBefore is the WAL file's size before this process opened the
// database (-1 when absent). Any read error means "not clean".
func (s *SQLite) cleanMarker(ctx context.Context, walBefore int64) bool {
	if walBefore > 0 {
		return false
	}
	var lineage, marker string
	var epoch, pages, pageSize int64
	if err := s.w.QueryRowContext(ctx, `SELECT lineage, epoch FROM meta WHERE id=1`).Scan(&lineage, &epoch); err != nil {
		return false
	}
	if err := s.w.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, settingCleanClose).Scan(&marker); err != nil {
		return false
	}
	if marker != cleanValue(lineage, epoch) {
		return false
	}
	if err := s.w.QueryRowContext(ctx, `SELECT p.page_count, s.page_size FROM pragma_page_count() p, pragma_page_size() s`).Scan(&pages, &pageSize); err != nil {
		return false
	}
	fi, err := os.Lstat(s.path)
	return err == nil && pages > 0 && fi.Size() == pages*pageSize
}

func cleanValue(lineage string, epoch int64) string {
	return lineage + " " + strconv.FormatInt(epoch, 10)
}

func walSize(path string) int64 {
	fi, err := os.Lstat(path + "-wal")
	if errors.Is(err, fs.ErrNotExist) {
		return -1
	}
	if err != nil {
		return 1 << 62 // unknown: treat as content left behind
	}
	return fi.Size()
}

// quickCheckBlocking runs quick_check on the writer before Open returns.
func (s *SQLite) quickCheckBlocking(ctx context.Context) error {
	start := time.Now()
	var qc string
	if err := s.w.QueryRowContext(ctx, `PRAGMA quick_check(1)`).Scan(&qc); err != nil {
		return classify(err, "quick_check")
	}
	if qc != "ok" {
		return fmt.Errorf("%w: quick_check failed", ErrCorrupt)
	}
	s.setIntegrity(IntegrityVerified, false, time.Since(start))
	return nil
}

func (s *SQLite) setIntegrity(st IntegrityState, background bool, d time.Duration) {
	s.msMu.Lock()
	s.ms.Integrity, s.ms.IntegrityBackground, s.ms.IntegrityDuration = st, background, d
	if st == IntegrityChecking {
		s.ms.IntegrityAt = time.Time{}
	} else {
		s.ms.IntegrityAt = s.now()
	}
	s.msMu.Unlock()
}

// startBackgroundCheck runs quick_check on a private read connection.
func (s *SQLite) startBackgroundCheck() {
	ctx, cancel := context.WithCancel(context.Background())
	s.bgCancel = cancel
	s.bgDone = make(chan struct{})
	s.setIntegrity(IntegrityChecking, true, 0)
	// The check holds a read snapshot: size-based retention defers until
	// it ends (space.go).
	s.snapHolders.Add(1)
	go func() {
		defer close(s.bgDone)
		defer s.snapHolders.Add(-1)
		s.backgroundCheck(ctx)
	}()
}

func (s *SQLite) quickCheckOnce(ctx context.Context) (string, error) {
	if quickCheckHook != nil {
		return quickCheckHook(ctx)
	}
	var qc string
	db := sql.OpenDB(newConnector(s.path, roleReader))
	db.SetMaxOpenConns(1)
	err := db.QueryRowContext(ctx, `PRAGMA quick_check(1)`).Scan(&qc)
	_ = db.Close()
	return qc, err
}

func (s *SQLite) backgroundCheck(ctx context.Context) {
	start := time.Now()
	var qc string
	var err error
	pause := bgCheckPause
	for attempt := 1; ; attempt++ {
		qc, err = s.quickCheckOnce(ctx)
		if err == nil || ctx.Err() != nil || errors.Is(classify(err, "quick_check"), ErrCorrupt) || attempt >= bgCheckAttempts {
			break
		}
		t := time.NewTimer(pause)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
		}
		pause *= 2
	}
	d := time.Since(start)
	if ctx.Err() != nil {
		s.setIntegrity(IntegrityUnverified, true, d)
		return
	}
	if err == nil && qc == "ok" {
		s.setIntegrity(IntegrityVerified, true, d)
		return
	}
	// Fail closed: refuse writes from now on, then record why.
	s.corrupt.Store(true)
	if err != nil && !errors.Is(classify(err, "quick_check"), ErrCorrupt) {
		s.setIntegrity(IntegrityCheckError, true, d)
		s.auditDirect("store.integrity", "quick_check=error")
		return
	}
	s.setIntegrity(IntegrityFailed, true, d)
	s.auditDirect("store.integrity", "quick_check=failed")
}

// auditDirect appends an audit row on the writer even when writes are
// refused because the integrity check failed. Best effort.
func (s *SQLite) auditDirect(action, detail string) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed.Load() || s.w == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = s.w.ExecContext(ctx, `INSERT INTO audit(at, actor, addr, action, target, detail) VALUES(?,?,?,?,?,?)`,
		s.now().UnixNano(), "system", "", action, "", detail)
}

// integrityVerified reports whether this session's check passed and no
// failure was seen since: only then may Close record a clean shutdown.
func (s *SQLite) integrityVerified() bool {
	if s.corrupt.Load() {
		return false
	}
	s.msMu.Lock()
	defer s.msMu.Unlock()
	return s.ms.Integrity == IntegrityVerified
}

// writeCleanMarker records a clean shutdown. Called by Close under wmu.
// It returns the write's error; nil also when no marker is due (no
// writer, integrity not verified, no lineage).
func (s *SQLite) writeCleanMarker() error {
	if s.w == nil || !s.integrityVerified() || len(s.lineage) != 32 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.w.ExecContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`,
		settingCleanClose, cleanValue(s.lineage, int64(s.epoch)), s.now().UnixNano())
	return err
}
