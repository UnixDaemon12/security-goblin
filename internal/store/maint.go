package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Retention batch sizes: each batch is one short write transaction, so the
// writer lock is released between batches and ingest can interleave.
const (
	retentionEventBatch    = 1000
	retentionIncidentBatch = 100
	vacuumPagesPerStep     = 2048
	maxRetentionSteps      = 1 << 20 // hard stop against a runaway loop
)

const day = 24 * time.Hour

// agePrunedSpan: age retention remembers the identities of the events it
// deletes that were received within this span before the cutoff (the
// youngest it deletes), which a finding still waiting in the engine may
// cite; older ones are not remembered, so they do not push size
// retention's identities out of the bounded list.
const agePrunedSpan = day

// ApplyRetention deletes, in bounded batches:
//   - resolved incidents whose resolution is older than ResolvedDays, with
//     their findings, evidence links, notes and status history;
//   - events received before now-EventDays that are not linked to any
//     remaining incident (so evidence of every retained incident is kept,
//     resolved ones included, until that incident itself expires).
//
// Then it returns free pages to the filesystem (incremental vacuum) in
// bounded steps, but only those the cap cannot reuse (vacuumKeepPages):
// with a maximum size, free pages that fit between the used size and the
// cap (plus the findings reserve) are kept for new events, as size
// retention's are, so an idle store does no vacuum work and the file does
// not shrink only to grow again (Linux gate r8: an idle hourly run moved
// every page size retention had freed). Finally it runs size-based
// retention (ReclaimSpace; see space.go), whose freed pages are kept for
// reuse. It stops early, returning the counts so far and the context
// error, if ctx is cancelled. Audit rows are never deleted.
func (s *SQLite) ApplyRetention(ctx context.Context, now time.Time) (RetentionResult, error) {
	var res RetentionResult
	if !trustedOK(now) {
		return res, fmt.Errorf("%w: time", ErrInvalid)
	}
	ret, err := s.Retention(ctx)
	if err != nil {
		return res, err
	}
	resCut := now.Add(-time.Duration(ret.ResolvedDays) * day).UnixNano()
	evCut := now.Add(-time.Duration(ret.EventDays) * day).UnixNano()

	// An idle pass takes no write transaction (v12, gate r9): one read
	// transaction finds whether any resolved incident or any event is old
	// enough (index seeks on the resolution time and on the oldest
	// receipt time), and each loop below runs only when one is.
	var incDue bool
	var oldest sql.NullInt64
	err = s.read(ctx, func(tx *sql.Tx) error {
		return classify(tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM incidents WHERE status='resolved' AND resolved_at>0 AND resolved_at<?),
 (SELECT min(received) FROM events)`, resCut).Scan(&incDue, &oldest), "retention due")
	})
	if err != nil {
		return res, err
	}
	evDue := oldest.Valid && oldest.Int64 < evCut

	for i := 0; incDue && i < maxRetentionSteps; i++ {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		var n int64
		err := s.write(ctx, func(tx *sql.Tx) error {
			var err error
			n, err = deleteResolvedBatch(ctx, tx, resCut)
			return err
		})
		if err != nil {
			return res, err
		}
		res.IncidentsDeleted += n
		if n < retentionIncidentBatch {
			break
		}
	}

	// Age deletes use size retention's batch (sizeBatch): two index
	// ranges from the keyset position read the candidates in receipt
	// order with their evidence flags, and one statement deletes the
	// chosen rows. Identities of events received within agePrunedSpan of
	// the cutoff are remembered (pruned.go), before each commit, so a
	// finding still held in the engine that cites one is recorded with a
	// pruned count instead of being refused.
	curR, curID := int64(-1<<63), int64(0)
	keyFrom := evCut - int64(agePrunedSpan)
	for i := 0; evDue && i < maxRetentionSteps; i++ {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		var b sizeBatchOut
		err := s.write(ctx, func(tx *sql.Tx) error {
			var err error
			b, err = sizeBatch(ctx, tx, evCut, math.MaxInt64, curR, curID, false, keyFrom, retentionEventBatch)
			if err == nil {
				s.pruned.add(b.keys)
			}
			return err
		})
		if err != nil {
			return res, err
		}
		curR, curID = b.lastR, b.lastID
		res.EventsDeleted += b.deleted
		if !b.more {
			break
		}
	}

	keep, free, err := s.vacuumKeepPages(ctx, ret.MaxBytes)
	if err != nil {
		return res, err
	}
	if free > keep {
		if err := s.vacuumFree(ctx, keep); err != nil {
			return res, err
		}
	}
	// Size-based retention after the age pass and the vacuum, so the pages
	// it frees stay in the freelist for reuse. Skipped (not waited for) if
	// a run started elsewhere (the engine) is in progress.
	if s.spaceMu.TryLock() {
		sr, err := s.reclaimSpace(ctx)
		s.spaceMu.Unlock()
		res.SizeEventsDeleted, res.SizeOutcome = sr.EventsDeleted, sr.Outcome
		if err != nil {
			return res, err
		}
	} else {
		res.SizeOutcome = SpaceBusy
	}
	res.BytesAfter, err = s.SizeBytes(ctx)
	return res, err
}

func deleteResolvedBatch(ctx context.Context, tx *sql.Tx, cutoff int64) (int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM incidents WHERE status='resolved' AND resolved_at>0 AND resolved_at<? ORDER BY resolved_at, id LIMIT ?`,
		cutoff, retentionIncidentBatch)
	if err != nil {
		return 0, classify(err, "retention incidents")
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, classify(err, "retention incidents")
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, classify(err, "retention incidents")
	}
	stmts := []string{
		`DELETE FROM finding_events WHERE finding_id IN (SELECT id FROM findings WHERE incident_id=?)`,
		`DELETE FROM finding_released WHERE finding_id IN (SELECT id FROM findings WHERE incident_id=?)`,
		`DELETE FROM findings WHERE incident_id=?`,
		`DELETE FROM coalesced_seen WHERE incident_id=?`,
		`DELETE FROM flood_groups WHERE incident_id=?`,
		`DELETE FROM incident_events WHERE incident_id=?`,
		`DELETE FROM notes WHERE incident_id=?`,
		`DELETE FROM status_changes WHERE incident_id=?`,
		`DELETE FROM incidents WHERE id=? AND status='resolved'`,
	}
	for _, id := range ids {
		for _, q := range stmts {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return 0, classify(err, "retention delete incident")
			}
		}
	}
	return int64(len(ids)), nil
}

// vacuumKeepPages is how many free pages the hourly vacuum keeps for
// reuse: none without a cap; with one, the free pages that fit between the
// used size and the cap plus the findings reserve (the most the used size
// can reach), so the file stays within what the cap allows while new
// events reuse them. free is the free pages now (read in the same
// transaction), so a pass with nothing to return skips the vacuum's write
// transaction.
func (s *SQLite) vacuumKeepPages(ctx context.Context, maxBytes int64) (keep, free int64, err error) {
	var used, size int64
	err = s.read(ctx, func(tx *sql.Tx) error {
		z, err := readSizes(ctx, tx)
		if err != nil {
			return err
		}
		used = z.used
		if err := classify(tx.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free), "freelist"); err != nil {
			return err
		}
		return classify(tx.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&size), "page size")
	})
	if err != nil || size <= 0 || maxBytes <= 0 {
		return 0, free, err
	}
	room := maxBytes + FindingsReserve(maxBytes) - used
	return max(room, 0) / size, free, nil
}

// vacuumFree returns free pages beyond keep to the filesystem in bounded
// steps (only effective on databases created with
// auto_vacuum=INCREMENTAL). With keep or fewer free pages it does nothing.
func (s *SQLite) vacuumFree(ctx context.Context, keep int64) error {
	keep = max(keep, 0)
	for i := 0; i < 4096; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		done := false
		err := func() error {
			if s.closed.Load() {
				return ErrClosed
			}
			s.wmu.Lock()
			defer s.wmu.Unlock()
			if s.closed.Load() {
				return ErrClosed
			}
			if s.corrupt.Load() {
				return errIntegrityFailed
			}
			var free int64
			if err := s.w.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
				return classify(err, "freelist")
			}
			n := min(free-keep, vacuumPagesPerStep)
			if n <= 0 {
				done = true
				return nil
			}
			if vacuumStepHook != nil {
				vacuumStepHook(n)
			}
			_, err := s.w.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, n))
			return classify(err, "incremental vacuum")
		}()
		if err != nil {
			return err
		}
		if done {
			break
		}
	}
	return nil
}

// vacuumStepHook, set only by tests, sees each incremental vacuum step's
// page count.
var vacuumStepHook func(pages int64)

// SizeBytes is the database file size (page_count*page_size) plus the
// current WAL file size. It is what the data directory holds for this
// database, excluding backups written elsewhere.
func (s *SQLite) SizeBytes(ctx context.Context) (int64, error) {
	var n int64
	err := s.read(ctx, func(tx *sql.Tx) error {
		return classify(tx.QueryRowContext(ctx, `SELECT p.page_count*s.page_size FROM pragma_page_count() p, pragma_page_size() s`).Scan(&n), "size")
	})
	if err != nil {
		return 0, err
	}
	if fi, err := os.Lstat(s.path + "-wal"); err == nil {
		n += fi.Size()
	}
	return n, nil
}

// checkDest validates a path for a new file: absolute, clean, not existing,
// in a directory that passes checkDir.
func checkDest(path string) error {
	if path == "" || strings.IndexByte(path, 0) >= 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("%w: destination path", ErrInvalid)
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%w: destination exists", ErrConflict)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: destination not accessible", ErrInvalid)
	}
	return checkDir(filepath.Dir(path))
}

// Backup writes a consistent snapshot to destPath with VACUUM INTO, then
// opens the copy read-only and runs a full integrity_check and the
// RestoreCheck validations. destPath must be absolute, must not exist, and
// its directory must pass the same policy as the data directory. The copy is
// mode 0600. On any failure the partial copy is removed.
//
// Not guaranteed: the backup is not encrypted or signed; protect it like the
// database. Backups of a running store do not block writers but do hold a
// read snapshot for their duration.
func (s *SQLite) Backup(ctx context.Context, destPath string) (err error) {
	if s.closed.Load() {
		return ErrClosed
	}
	if err := checkDest(destPath); err != nil {
		return err
	}
	if err := createPrivate(destPath); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(destPath)
		}
	}()
	// VACUUM INTO holds a read snapshot: size-based retention defers
	// meanwhile (space.go).
	s.snapHolders.Add(1)
	err = vacuumInto(ctx, s.path, destPath)
	s.snapHolders.Add(-1)
	if err != nil {
		return err
	}
	info, err := RestoreCheck(ctx, destPath)
	if err != nil {
		return err
	}
	if info.Lineage != s.lineage {
		return fmt.Errorf("%w: backup lineage mismatch", ErrCorrupt)
	}
	return nil
}

// BackupDir backs up the database in data directory dir to destPath
// without opening it as a Store, so it works while a server holds the
// directory lock: SQLite's WAL lets VACUUM INTO read a consistent snapshot
// beside the running writer. The data directory and database file must
// pass the same ownership and mode policy as Open. destPath follows the
// rules of SQLite.Backup; the copy is validated with RestoreCheck, whose
// result is returned. On failure the partial copy is removed.
//
// Not guaranteed: the snapshot is consistent but not coordinated with the
// running engine's in-memory queue (events not yet committed are not in
// it).
func BackupDir(ctx context.Context, dir, destPath string) (info BackupInfo, err error) {
	if dir == "" || strings.IndexByte(dir, 0) >= 0 {
		return info, fmt.Errorf("%w: data directory", ErrInvalid)
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return info, fmt.Errorf("%w: data directory", ErrInvalid)
	}
	if err := checkDir(dir); err != nil {
		return info, err
	}
	src := filepath.Join(dir, DBFileName)
	for _, p := range []string{src, src + "-wal", src + "-shm"} {
		if _, err := checkFile(p, p == src); err != nil {
			return info, err
		}
	}
	// A newer format is refused before VACUUM INTO opens the file
	// read-write (format.go). A server may hold the database: unless no
	// WAL exists (no server has it open), the probe takes part in WAL
	// locking instead of reading the file immutable.
	if err := probeFormat(ctx, src, walSize(src) < 0); err != nil {
		return info, err
	}
	if err := checkDest(destPath); err != nil {
		return info, err
	}
	if err := createPrivate(destPath); err != nil {
		return info, err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(destPath)
		}
	}()
	if err := vacuumInto(ctx, src, destPath); err != nil {
		return info, err
	}
	return RestoreCheck(ctx, destPath)
}

// vacuumInto writes a snapshot of the database at src to dest (which
// exists, empty) and syncs it and its directory.
func vacuumInto(ctx context.Context, src, dest string) error {
	snap := sql.OpenDB(newConnector(src, roleSnap))
	snap.SetMaxOpenConns(1)
	_, verr := snap.ExecContext(ctx, `VACUUM INTO ?`, dest)
	cerr := snap.Close()
	if verr != nil {
		return classify(verr, "vacuum into")
	}
	if cerr != nil {
		return classify(cerr, "close snapshot")
	}
	if err := syncFile(dest); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(dest)); err != nil {
		return fmt.Errorf("store: sync backup directory: %w", err)
	}
	return nil
}

func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|oNoFollow, 0)
	if err != nil {
		return fmt.Errorf("store: open backup: %w", err)
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("store: sync backup: %w", err)
	}
	return nil
}

// BackupInfo describes a validated backup file.
type BackupInfo struct {
	Lineage       string
	RestoredFrom  string // lineage this database was restored from, "" if never
	SchemaVersion int
	Epoch         uint32
	Created       time.Time
	SQLiteVersion string // engine that applied the newest migration
	Events        int64
	Incidents     int64
}

// RestoreCheck validates a backup file without modifying it: regular file,
// not a symlink, Security Goblin application id, known schema version (and,
// for the current version, an exact schema match), full integrity_check and
// foreign_key_check. It reports the backup's lineage. It never repairs.
func RestoreCheck(ctx context.Context, path string) (BackupInfo, error) {
	var info BackupInfo
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return info, fmt.Errorf("%w: backup path", ErrInvalid)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return info, fmt.Errorf("%w: backup not accessible", ErrInvalid)
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return info, fmt.Errorf("%w: backup is not a non-empty regular file", ErrInvalid)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return info, fmt.Errorf("%w: backup path", ErrInvalid)
	}
	// A backup of a newer format is named as such, not as a failed
	// integrity check (format.go).
	if err := probeFormat(ctx, abs, true); err != nil {
		return info, err
	}
	db := sql.OpenDB(newConnector(abs, roleCheck))
	defer db.Close()
	db.SetMaxOpenConns(1)
	var ic string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&ic); err != nil {
		return info, classify(err, "integrity_check")
	}
	if ic != "ok" {
		return info, fmt.Errorf("%w: integrity_check failed", ErrCorrupt)
	}
	var appID, uv int64
	if err := db.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&appID); err != nil || appID != applicationID {
		return info, fmt.Errorf("%w: not a Security Goblin database", ErrCorrupt)
	}
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&uv); err != nil {
		return info, classify(err, "user_version")
	}
	var maxV sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&maxV); err != nil ||
		!maxV.Valid || maxV.Int64 < 1 || maxV.Int64 > int64(schemaVersion()) || maxV.Int64 != uv {
		return info, fmt.Errorf("%w: unknown schema version", ErrCorrupt)
	}
	info.SchemaVersion = int(maxV.Int64)
	if info.SchemaVersion == schemaVersion() {
		want, err := expectedSchema(ctx)
		if err != nil {
			return info, err
		}
		got, err := readSchema(ctx, db)
		if err != nil || !sameSchema(got, want) {
			return info, fmt.Errorf("%w: schema objects differ from this version", ErrCorrupt)
		}
	}
	rows, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return info, classify(err, "foreign_key_check")
	}
	bad, err := anyRow(rows)
	if err != nil {
		return info, classify(err, "foreign_key_check")
	}
	if bad {
		return info, fmt.Errorf("%w: foreign key violations", ErrCorrupt)
	}
	var epoch, created int64
	if err := db.QueryRowContext(ctx, `SELECT lineage, epoch, created, restored_from FROM meta WHERE id=1`).Scan(&info.Lineage, &epoch, &created, &info.RestoredFrom); err != nil ||
		len(info.Lineage) != 32 || epoch < 0 || epoch > 1<<32-1 {
		return info, fmt.Errorf("%w: meta unreadable", ErrCorrupt)
	}
	info.Epoch, info.Created = uint32(epoch), fromNanos(created)
	if err := db.QueryRowContext(ctx, `SELECT sqlite_version FROM schema_migrations ORDER BY version DESC LIMIT 1`).Scan(&info.SQLiteVersion); err != nil {
		return info, classify(err, "read migrations")
	}
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM incidents)`).Scan(&info.Events, &info.Incidents); err != nil {
		return info, classify(err, "count")
	}
	return info, nil
}

// rowIter is the part of *sql.Rows that anyRow uses.
type rowIter interface {
	Next() bool
	Err() error
	Close() error
}

// anyRow reports whether rows yields at least one row and closes it. An
// error while stepping or closing is returned, never read as "no rows":
// a check that could not run must not pass (fail closed).
func anyRow(rows rowIter) (bool, error) {
	found := rows.Next()
	err := rows.Err()
	if cerr := rows.Close(); err == nil {
		err = cerr
	}
	return found, err
}

// Restore copies a validated backup into dir as a new database. dir must
// pass the data directory policy, must not be in use (the directory lock is
// taken) and must not already contain a database. The restored database gets
// a NEW random lineage id and records the backup's lineage in restored_from,
// so siblings and exports can tell a restored history from the original.
// The boot epoch continues from the backup's value and is incremented at the
// next Open. Returns the new lineage.
func Restore(ctx context.Context, backupPath, dir string) (string, error) {
	info, err := RestoreCheck(ctx, backupPath)
	if err != nil {
		return "", err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("%w: data directory", ErrInvalid)
	}
	if err := checkDir(dir); err != nil {
		return "", err
	}
	lock, err := lockDir(filepath.Join(dir, lockFileName))
	if err != nil {
		return "", err
	}
	defer lock.Close()
	target := filepath.Join(dir, DBFileName)
	for _, p := range []string{target, target + "-wal", target + "-shm", target + "-journal"} {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("%w: data directory already holds a database", ErrConflict)
		}
	}
	lin, err := newLineage()
	if err != nil {
		return "", err
	}
	tmp := filepath.Join(dir, ".restore-"+lin[:12]+".db")
	if err := createPrivate(tmp); err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			for _, p := range []string{tmp, tmp + "-wal", tmp + "-shm", tmp + "-journal"} {
				_ = os.Remove(p)
			}
		}
	}()
	if err := copyFile(backupPath, tmp); err != nil {
		return "", err
	}
	db := sql.OpenDB(newConnector(tmp, roleWriter))
	db.SetMaxOpenConns(1)
	_, err = db.ExecContext(ctx, `UPDATE meta SET lineage=?, restored_from=? WHERE id=1`, lin, info.Lineage)
	if err == nil {
		_, err = db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	}
	if err == nil {
		_, err = db.ExecContext(ctx, `PRAGMA journal_mode=DELETE`)
	}
	if cerr := db.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", classify(err, "restore relineage")
	}
	for _, side := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(tmp + side); !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("store: restore left side file")
		}
	}
	if err := syncFile(tmp); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		return "", fmt.Errorf("store: restore rename: %w", err)
	}
	ok = true
	if err := syncDir(dir); err != nil {
		return lin, fmt.Errorf("store: sync data directory: %w", err)
	}
	return lin, nil
}

func copyFile(src, dst string) error {
	in, err := os.OpenFile(src, os.O_RDONLY|oNoFollow, 0)
	if err != nil {
		return fmt.Errorf("%w: backup not readable", ErrInvalid)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_TRUNC|oNoFollow, 0)
	if err != nil {
		return fmt.Errorf("store: open restore target: %w", err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("store: copy backup: %w", err)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return fmt.Errorf("store: sync restore: %w", err)
	}
	return out.Close()
}
