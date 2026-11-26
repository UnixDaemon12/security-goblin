package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DBFileName is the database file inside the data directory.
const DBFileName = "security-goblin.db"

const lockFileName = "security-goblin.lock"

// readerConns bounds the reader pool. The writer is always exactly one
// connection.
const readerConns = 4

// ErrClosed is returned by every method after Close.
var ErrClosed = errors.New("store closed")

// errIntegrityFailed is returned by every write after the background
// integrity check failed.
var errIntegrityFailed = fmt.Errorf("%w: integrity check failed; writes refused", ErrCorrupt)

// DefaultRetention applies to a new database until SetRetention is called.
var DefaultRetention = Retention{EventDays: 30, ResolvedDays: 90, MaxBytes: 4 << 30}

// SQLite implements Store on one SQLite file in WAL mode.
//
// Guarantees: every write goes through a single connection under a mutex, in
// one transaction; PRAGMAs are verified on every connection; the schema is
// compared object-by-object with the expected schema at Open; unknown or
// newer schema versions and failed quick_check are refused (ErrCorrupt) and
// never repaired.
//
// Not guaranteed: durability across power loss depends on the filesystem and
// disk honouring fsync; process-kill tests do not prove it. The advisory lock
// file only excludes cooperating processes. Data integrity against an
// attacker who can write the data directory is out of scope (the directory
// must be private to the service user). Parent directories of dir are not
// checked for symlinks or ownership.
type SQLite struct {
	dir  string
	path string

	w *sql.DB // exactly one connection; all writes
	// r is the bounded query_only reader pool. It is set once by Open and
	// never cleared (RC-STORE-5): read and readDetached use it without a
	// lock, so Close closes the pool (later calls fail and map to
	// ErrClosed) and records that in rClosed instead of setting r to nil.
	r       *sql.DB
	rClosed bool // guarded by wmu (or single-threaded Open)
	lock    *os.File

	wmu sync.Mutex                // serializes every write transaction
	ret atomic.Pointer[Retention] // cached policy; replaced after a committed SetRetention

	epoch         uint32
	lineage       string
	sqliteVersion string

	now    func() time.Time
	closed atomic.Bool

	// afterCommit, set only by tests, replaces a successful Commit's nil
	// error to simulate a commit whose outcome was reported as failed.
	afterCommit func() error
	// noGlobalEvidence, set only by tests, turns the global evidence bound
	// off (tests of size retention's own handling of protected evidence).
	noGlobalEvidence bool

	// corrupt is set when the background integrity check fails: every
	// later write is refused with ErrCorrupt (fail closed).
	corrupt  atomic.Bool
	bgCancel context.CancelFunc // background integrity check (nil if none)
	bgDone   chan struct{}

	spaceMu      sync.Mutex // one ReclaimSpace run at a time
	msMu         sync.Mutex // guards ms, spaceAudited and spaceQuietReleased
	ms           MaintStatus
	spaceAudited map[SpaceOutcome]time.Time
	// spaceQuietReleased is the evidence links released by size runs whose
	// audit row was rate-limited away, carried into the next row (auditSpace)
	// and persisted (settingSpaceQuietReleased, spacepending.go).
	spaceQuietReleased int64

	// pruned remembers identities size-based retention deleted; marks
	// date commits by row id (pruned.go).
	pruned prunedSet
	marks  commitMarks
	// snapHolders counts this process's long read snapshots in progress
	// (background integrity check, Backup): size-based retention defers
	// while one is held (space.go).
	snapHolders atomic.Int32
	// evp is the evidence policy in force (evidence.go); nil means
	// DefaultEvidencePolicy.
	evp atomic.Pointer[EvidencePolicy]
	// evShare is the global evidence share in force (evidence.go); 0
	// means DefaultEvidenceSharePct.
	evShare atomic.Int32
	// incRate is the incident rate in force (flood.go); 0 means
	// DefaultIncidentRate.
	incRate atomic.Int32
	// evLinkDelta counts incident evidence links committed (net of
	// releases) since size retention last counted them (space.go).
	evLinkDelta atomic.Int64
	// budgetReleased counts evidence links the per-incident budget
	// released in committed batches since Open
	// (MaintStatus.BudgetEvidenceReleased).
	budgetReleased atomic.Uint64
	// spaceNeed is the growth of the last events batch refused because it
	// would not fit under the cap; the next size-retention run makes room
	// for it even below the high watermark (space.go).
	spaceNeed atomic.Int64

	// The background WAL checkpointer (checkpoint.go).
	ckpt          *sql.DB
	ckptCancel    context.CancelFunc
	ckptKick      chan struct{}
	ckptDone      chan struct{}
	ckptRuns      atomic.Uint64
	ckptLocked    atomic.Uint64 // passes finished under the writer lock
	ckptTruncated atomic.Uint64 // idle TRUNCATE checkpoints that emptied the WAL

	// growth is size retention's record of the used size at its last
	// check (space.go: early start); guarded by spaceMu.
	growth spaceGrowth
	// The high-watermark backstop (space.go): the policy's HighPct in
	// prune mode (0: off), whether a batch at or above it may wake the
	// space loop, the wake channel (capacity 1) and the signals sent.
	spaceHighPct atomic.Int32
	spaceArmed   atomic.Bool
	spaceWake    chan struct{}
	spaceWoken   atomic.Uint64
	// live caches the sizes read for MaintStatus (status.go).
	live liveSizes
}

var _ Store = (*SQLite)(nil)

// Open opens (creating if needed) the database in dir. See SQLite for the
// guarantees. dir must already exist.
func Open(ctx context.Context, dir string) (*SQLite, error) {
	return open(ctx, dir, time.Now)
}

func open(ctx context.Context, dir string, now func() time.Time) (_ *SQLite, err error) {
	if dir == "" || strings.IndexByte(dir, 0) >= 0 {
		return nil, fmt.Errorf("%w: data directory", ErrInvalid)
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: data directory", ErrInvalid)
	}
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	s := &SQLite{dir: dir, path: filepath.Join(dir, DBFileName), now: now, spaceAudited: map[SpaceOutcome]time.Time{},
		spaceWake: make(chan struct{}, 1)}
	defer func() {
		if err != nil {
			s.closeAll()
		}
	}()
	if s.lock, err = lockDir(filepath.Join(dir, lockFileName)); err != nil {
		return nil, err
	}
	exists, err := checkFile(s.path, false)
	if err != nil {
		return nil, err
	}
	for _, side := range []string{"-wal", "-shm", "-journal"} {
		if _, err := checkFile(s.path+side, false); err != nil {
			return nil, err
		}
	}
	if exists {
		// The format is read without writing before anything opens the
		// file read-write (format.go): a newer database is refused
		// byte for byte unchanged. The directory lock is held, so no
		// process writes the file; with an absent or empty WAL the
		// probe opens it immutable and creates no side file.
		if err := probeFormat(ctx, s.path, walSize(s.path) <= 0); err != nil {
			return nil, err
		}
	} else {
		if err := createPrivate(s.path); err != nil {
			return nil, err
		}
		if err := syncDir(dir); err != nil {
			return nil, fmt.Errorf("store: sync data directory: %w", err)
		}
	}

	walBefore := walSize(s.path)
	s.w = sql.OpenDB(newConnector(s.path, roleWriter))
	s.w.SetMaxOpenConns(1)
	s.w.SetMaxIdleConns(1)
	s.w.SetConnMaxLifetime(0)
	s.w.SetConnMaxIdleTime(0)
	if err := s.w.PingContext(ctx); err != nil {
		return nil, classify(err, "open database")
	}
	// The side files now exist; re-check them (SQLite creates them with the
	// database file's mode).
	for _, side := range []string{"-wal", "-shm"} {
		if _, err := checkFile(s.path+side, false); err != nil {
			return nil, err
		}
	}
	if err := s.w.QueryRowContext(ctx, `SELECT sqlite_version()`).Scan(&s.sqliteVersion); err != nil {
		return nil, classify(err, "read sqlite version")
	}
	if versionNumber(s.sqliteVersion) < minSQLiteVersion {
		return nil, fmt.Errorf("%w: sqlite engine too old", ErrCorrupt)
	}
	// See integrity.go: after a provably clean shutdown a large database is
	// checked in the background; otherwise quick_check blocks Open.
	background := false
	if s.cleanMarker(ctx, walBefore) {
		if fi, err := os.Lstat(s.path); err == nil && fi.Size() > blockingCheckBytes {
			background = true
		}
	}
	if !background {
		if err := s.quickCheckBlocking(ctx); err != nil {
			return nil, err
		}
	}
	if err := s.migrate(ctx); err != nil {
		return nil, err
	}
	if err := s.bootMeta(ctx); err != nil {
		return nil, err
	}
	ret, err := loadRetention(ctx, s.w)
	if err != nil {
		return nil, err
	}
	s.ret.Store(&ret)
	if err := s.loadEvidencePolicy(ctx); err != nil {
		return nil, err
	}
	if err := s.loadQuietReleased(ctx); err != nil {
		return nil, err
	}
	if err := s.w.QueryRowContext(ctx, `SELECT coalesce(max(id),0) FROM events`).Scan(&s.marks.baseline); err != nil {
		return nil, classify(err, "read event ids")
	}

	s.r = sql.OpenDB(newConnector(s.path, roleReader))
	s.r.SetMaxOpenConns(readerConns)
	s.r.SetMaxIdleConns(readerConns)
	s.r.SetConnMaxIdleTime(5 * time.Minute)
	if err := s.r.PingContext(ctx); err != nil {
		return nil, classify(err, "open reader")
	}
	if err := s.startCheckpointer(ctx); err != nil {
		return nil, err
	}
	if p, invalid, err := s.loadSizePolicy(ctx); err == nil {
		s.ms.SizeMode, s.ms.SizeHighPct, s.ms.SizeLowPct, s.ms.SizePolicyInvalid = p.Mode, p.HighPct, p.LowPct, invalid
		// The backstop works from the first batch, not only after the
		// first check: armed, so a store opened above the high
		// watermark wakes a run at its first events batch.
		if p.Mode == SizePrune && ret.MaxBytes > 0 {
			s.spaceHighPct.Store(int32(p.HighPct))
			s.spaceArmed.Store(true)
		}
	}
	s.ms.SpaceMaxBytes = ret.MaxBytes
	if background {
		s.startBackgroundCheck()
	}
	return s, nil
}

// versionNumber converts "3.54.1" to 3054001; malformed input yields 0.
func versionNumber(v string) int {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return 0
	}
	n := 0
	for i := 0; i < 3; i++ {
		x := 0
		if i < len(parts) {
			var err error
			if x, err = strconv.Atoi(parts[i]); err != nil || x < 0 || x > 999 {
				return 0
			}
		}
		n = n*1000 + x
	}
	return n
}

// migrate checks the header and schema and applies pending migrations.
func (s *SQLite) migrate(ctx context.Context) error {
	var appID, userVersion int64
	if err := s.w.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&appID); err != nil {
		return classify(err, "read application_id")
	}
	if err := s.w.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&userVersion); err != nil {
		return classify(err, "read user_version")
	}
	var objects int
	if err := s.w.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema`).Scan(&objects); err != nil {
		return classify(err, "read schema")
	}
	current := 0
	switch {
	case appID == 0 && userVersion == 0 && objects == 0:
		// brand new database
	case appID != applicationID:
		return fmt.Errorf("%w: not a Security Goblin database", ErrCorrupt)
	default:
		var maxV sql.NullInt64
		if err := s.w.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&maxV); err != nil {
			return fmt.Errorf("%w: schema_migrations unreadable", ErrCorrupt)
		}
		current = int(maxV.Int64)
		if !maxV.Valid || current < 1 || current > schemaVersion() || int64(current) != userVersion {
			return fmt.Errorf("%w: unknown schema version", ErrCorrupt)
		}
		var n int
		if err := s.w.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&n); err != nil || n != current {
			return fmt.Errorf("%w: schema_migrations inconsistent", ErrCorrupt)
		}
	}
	for v := current + 1; v <= schemaVersion(); v++ {
		if err := s.applyMigration(ctx, v); err != nil {
			return err
		}
	}
	want, err := expectedSchema(ctx)
	if err != nil {
		return err
	}
	got, err := readSchema(ctx, s.w)
	if err != nil {
		return classify(err, "read schema")
	}
	if !sameSchema(got, want) {
		return fmt.Errorf("%w: schema objects differ from this version", ErrCorrupt)
	}
	return nil
}

// migrationHook lets tests fail a migration midway; nil in production.
var migrationHook func(version int) error

func (s *SQLite) applyMigration(ctx context.Context, v int) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return classify(err, "begin migration")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, migrations[v-1]); err != nil {
		return classify(err, "migration "+strconv.Itoa(v))
	}
	if fn := migrationData[v]; fn != nil {
		if err := fn(ctx, tx); err != nil {
			return err
		}
	}
	if migrationHook != nil {
		if err := migrationHook(v); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied, sqlite_version) VALUES(?, ?, sqlite_version())`, v, s.now().UnixNano()); err != nil {
		return classify(err, "record migration")
	}
	if v == 1 {
		if _, err := tx.ExecContext(ctx, `PRAGMA application_id=`+strconv.Itoa(applicationID)); err != nil {
			return classify(err, "set application_id")
		}
		lin, err := newLineage()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO meta(id, lineage, epoch, created) VALUES(1, ?, 0, ?)`, lin, s.now().UnixNano()); err != nil {
			return classify(err, "create meta")
		}
		d := DefaultRetention
		if _, err := tx.ExecContext(ctx, `INSERT INTO retention_policy(id, event_days, resolved_days, max_bytes) VALUES(1, ?, ?, ?)`, d.EventDays, d.ResolvedDays, d.MaxBytes); err != nil {
			return classify(err, "create retention")
		}
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=`+strconv.Itoa(v)); err != nil {
		return classify(err, "set user_version")
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: migration commit: %v", ErrUncertain, err)
	}
	return nil
}

func newLineage() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("store: random lineage: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// bootMeta increments the boot epoch atomically and loads the lineage.
func (s *SQLite) bootMeta(ctx context.Context) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var epoch int64
		if err := tx.QueryRowContext(ctx, `SELECT lineage, epoch FROM meta WHERE id=1`).Scan(&s.lineage, &epoch); err != nil {
			return fmt.Errorf("%w: meta unreadable", ErrCorrupt)
		}
		if len(s.lineage) != 32 || epoch < 0 || epoch >= 1<<32-1 {
			return fmt.Errorf("%w: meta out of range", ErrCorrupt)
		}
		epoch++
		if _, err := tx.ExecContext(ctx, `UPDATE meta SET epoch=? WHERE id=1`, epoch); err != nil {
			return classify(err, "update epoch")
		}
		// From here on a crash is an unclean shutdown (integrity.go).
		if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, settingCleanClose); err != nil {
			return classify(err, "clear clean-shutdown marker")
		}
		s.epoch = uint32(epoch)
		return nil
	})
}

// write runs fn in one IMMEDIATE transaction on the single writer connection.
// Any error from fn rolls the whole transaction back. A failed commit is
// reported as ErrUncertain: the caller must not assume success or failure.
func (s *SQLite) write(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return s.writeThen(ctx, fn, nil)
}

// writeThen is write with onCommit run under the writer lock after a
// successful commit (used to update cached state).
func (s *SQLite) writeThen(ctx context.Context, fn func(tx *sql.Tx) error, onCommit func()) error {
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
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return classify(err, "begin")
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	committed = true
	err = tx.Commit()
	if err == nil && s.afterCommit != nil {
		err = s.afterCommit()
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUncertain, err)
	}
	s.kickCheckpointer()
	if onCommit != nil {
		onCommit()
	}
	return nil
}

// readCheckedHook, set only by tests, runs in read and readDetached between
// the closed check and the use of the reader pool.
var readCheckedHook func()

// read runs fn in one read-only transaction (a consistent WAL snapshot).
func (s *SQLite) read(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if s.closed.Load() {
		return ErrClosed
	}
	if readCheckedHook != nil {
		readCheckedHook()
	}
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		if s.closed.Load() {
			return ErrClosed // Close ran after the check above
		}
		return classify(err, "begin read")
	}
	defer tx.Rollback()
	return fn(tx)
}

// readDetached runs fn in one read transaction on a pooled reader
// connection whose statements are not watched for ctx's end. Through a
// *sql.Tx every statement started two goroutines (database/sql's watch of
// the transaction's context for the rows, and the driver's interrupt
// watch), which a search of many short statements paid in scheduler
// wake-ups and which showed as goroutine spikes under load (v14). The
// wait for a connection still ends with ctx; fn gets a context that is
// never cancelled for its statements and must bound its own work and
// check ctx between statements (the search budget does).
func (s *SQLite) readDetached(ctx context.Context, fn func(qctx context.Context, q querier) error) error {
	if s.closed.Load() {
		return ErrClosed
	}
	if readCheckedHook != nil {
		readCheckedHook()
	}
	c, err := s.r.Conn(ctx)
	if err != nil {
		if s.closed.Load() {
			return ErrClosed // Close ran after the check above
		}
		return classify(err, "begin read")
	}
	qctx := context.WithoutCancel(ctx)
	if _, err := c.ExecContext(qctx, `BEGIN`); err != nil {
		discardConn(c)
		return classify(err, "begin read")
	}
	ended := false
	defer func() {
		if !ended {
			discardConn(c) // fn panicked: never reuse the connection
		}
	}()
	ferr := fn(qctx, c)
	ended = true
	if _, err := c.ExecContext(qctx, `ROLLBACK`); err != nil {
		// Never hand a connection still inside a transaction back to
		// the pool.
		discardConn(c)
		if ferr == nil {
			ferr = classify(err, "end read")
		}
		return ferr
	}
	_ = c.Close()
	return ferr
}

// discardConn closes c's driver connection instead of returning it to the
// pool.
func discardConn(c *sql.Conn) {
	_ = c.Raw(func(any) error { return driver.ErrBadConn })
	_ = c.Close()
}

// CloseTimings is how long each phase of Close took (fixed phases; the
// serve command logs them at shutdown). Total is the whole call.
type CloseTimings struct {
	// Check: waiting for a background integrity check to stop (it is
	// cancelled first; at most closeCheckWait).
	Check time.Duration
	// Checkpointer: stopping the background checkpointer.
	Checkpointer time.Duration
	// Marker: recording the clean shutdown (one commit).
	Marker time.Duration
	// Optimize: PRAGMA optimize, bounded by analysis_limit and
	// closeOptimizeWait.
	Optimize time.Duration
	// Checkpoint: the last checkpoint, which copies the rest of the WAL
	// into the database, syncs it and truncates the WAL.
	Checkpoint time.Duration
	// Connections: closing the connections and releasing the lock.
	Connections time.Duration
	Total       time.Duration
	// WALBytes is the WAL file's size when Close started.
	WALBytes int64
	// MarkerFailed: the clean-shutdown marker was attempted and not
	// written (the next Open then checks the database before use).
	// CheckpointIncomplete: the last checkpoint failed, or could not copy
	// and truncate the whole WAL (a reader held a snapshot); the WAL is
	// replayed at the next Open. Neither loses a commit: Close's error is
	// unchanged, and callers that report to an operator (aegis pair)
	// warn on them.
	MarkerFailed         bool
	CheckpointIncomplete bool
}

// Shutdown bounds (v12, gate r9: a clean stop took 8-10 s after the
// engine stopped). None of them trades durability: every commit is
// already synced to the WAL, and the last checkpoint below is not bounded.
const (
	// closeCheckWait bounds the wait for a cancelled background integrity
	// check. It only reads; if it has not stopped, Close goes on (the
	// clean-shutdown marker is not written then: the check did not pass).
	closeCheckWait = time.Second
	// closeOptimizeWait bounds PRAGMA optimize (interrupted after it;
	// optimize only refreshes the query planner's statistics).
	closeOptimizeWait = time.Second
	// closeAnalysisLimit is the rows per index optimize may sample.
	closeAnalysisLimit = 400
)

// Close closes all connections and releases the directory lock. Further
// calls return ErrClosed.
func (s *SQLite) Close() error {
	_, err := s.CloseTimed()
	return err
}

// CloseTimed is Close, reporting how long each phase took.
func (s *SQLite) CloseTimed() (CloseTimings, error) {
	var ct CloseTimings
	if s.closed.Swap(true) {
		return ct, ErrClosed
	}
	start := time.Now()
	ct.WALBytes = max(s.walBytes(), 0)
	lap := func(d *time.Duration, t time.Time) time.Time {
		n := time.Now()
		*d = n.Sub(t)
		return n
	}
	t := start
	if s.bgCancel != nil {
		s.bgCancel()
		w := time.NewTimer(closeCheckWait)
		select {
		case <-s.bgDone:
		case <-w.C:
		}
		w.Stop()
	}
	t = lap(&ct.Check, t)
	errCk := s.stopCheckpointer()
	t = lap(&ct.Checkpointer, t)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.w != nil {
		s.flushQuietReleasedLocked()
		ct.MarkerFailed = s.writeCleanMarker() != nil
		t = lap(&ct.Marker, t)
		ctx, cancel := context.WithTimeout(context.Background(), closeOptimizeWait)
		if _, err := s.w.ExecContext(ctx, `PRAGMA analysis_limit=`+strconv.Itoa(closeAnalysisLimit)); err == nil {
			_, _ = s.w.ExecContext(ctx, `PRAGMA optimize`)
		}
		cancel()
		t = lap(&ct.Optimize, t)
		// Readers first, so the last checkpoint can copy the whole WAL
		// and truncate it; closing the writer then has nothing left to
		// copy.
		if s.r != nil && !s.rClosed {
			_ = s.r.Close()
			s.rClosed = true
		}
		// A reader that outlived closeCheckWait (the background check)
		// may still hold a snapshot: wait for it at most a second. If
		// the WAL cannot be truncated the next Open sees content left
		// behind and checks the database before use (integrity.go).
		ct.CheckpointIncomplete = true
		if _, err := s.w.Exec(`PRAGMA busy_timeout=1000`); err == nil {
			// The checkpoint answers busy (1 when it could not finish),
			// the WAL's frames and the frames copied.
			var busy, logFrames, copied int64
			if err := s.w.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &copied); err == nil {
				ct.CheckpointIncomplete = busy != 0 || logFrames != copied
			}
		}
		t = lap(&ct.Checkpoint, t)
	}
	err := errors.Join(errCk, s.closeAll())
	lap(&ct.Connections, t)
	ct.Total = time.Since(start)
	return ct, err
}

func (s *SQLite) closeAll() error {
	var errs []error
	errs = append(errs, s.stopCheckpointer())
	if s.r != nil && !s.rClosed {
		errs = append(errs, s.r.Close())
		s.rClosed = true
	}
	if s.w != nil {
		errs = append(errs, s.w.Close())
		s.w = nil
	}
	if s.lock != nil {
		errs = append(errs, s.lock.Close())
		s.lock = nil
	}
	return errors.Join(errs...)
}

// Epoch is the boot epoch assigned at Open (1 on the first open).
func (s *SQLite) Epoch() uint32 { return s.epoch }

// Lineage is the random id created with the database (32 hex chars).
func (s *SQLite) Lineage() string { return s.lineage }

// SQLiteVersion reports the embedded engine version.
func (s *SQLite) SQLiteVersion() string { return s.sqliteVersion }

// ---- time helpers ----
//
// Trusted times (Received, finding At, audit, …) are stored as UTC Unix
// nanoseconds and must lie within [minTrusted, maxTrusted]. Event.Observed is
// a source clock, so it is stored losslessly as seconds + nanoseconds.

var (
	minTrusted = time.Date(1971, 1, 1, 0, 0, 0, 0, time.UTC)
	maxTrusted = time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
)

func trustedOK(t time.Time) bool { return !t.Before(minTrusted) && !t.After(maxTrusted) }

// optTime encodes an optional trusted time: zero -> 0.
func optTime(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromNanos(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}
