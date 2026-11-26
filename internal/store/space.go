package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
)

// Size-based retention.
//
// MaxBytes is a hard cap: ApplyBatch refuses events with ErrFull once the
// used size (pages in use times the page size; free pages are reusable and
// not counted, and neither is the WAL file, see UsedBytes) reaches it.
// Size-based retention keeps the database below the cap so
// ingest does not stop: when the used size reaches the high watermark
// (SizePolicy.HighPct of MaxBytes) ReclaimSpace deletes the oldest events
// first, in bounded batches (one short write transaction each), until the
// used size is at or below the low watermark (LowPct). The freed pages stay
// in the file's freelist and are reused by new events. After a run that
// deleted events the WAL is checkpointed (and truncated when no read
// snapshot of this process is held).
//
// What is never deleted by size-based retention:
//   - an event that is evidence of any incident still in the store (open,
//     acknowledged or resolved): the foreign keys are ON DELETE RESTRICT and
//     the delete statement skips linked events. Evidence of a resolved
//     incident is kept until the incident itself expires by age
//     (Retention.ResolvedDays); size pressure never removes incidents,
//     findings, notes or status history.
//   - events received within the last recent floor, and events younger
//     than detect.MaxWindow committed within it (tier 2 age is also
//     measured from commit, so events that waited in the engine's retry
//     loop are not deleted as they commit; see commitMarks). The floor is
//     SpaceRecentFloor, shortened (never below SpaceMinRecentFloor) when
//     its events would take more than FloorSharePct of the cap at the
//     measured ingest rate; such a run warns and is audited
//     ("retention.size.floor"). Events younger than detect.MaxWindow are deleted only
//     when deleting every older candidate did not bring the used size below
//     the high watermark (tier 2). A finding that later cites an event size
//     retention deleted is still recorded, with the surviving references
//     and a pruned-evidence count (pruned.go), so the incident is opened.
//   - audit rows, settings, sources, users and tokens.
//
// A run's cost follows what it can delete: evidence it has examined once
// sits behind a protected-prefix skip that later runs do not read again
// (spaceScan), each batch reads its candidates and their evidence flags in
// one statement and deletes in one statement, and a run with nothing
// deletable left reads nothing but the skip's next row.
//
// A run stops early, with a distinct outcome, when deleting frees nothing
// (SpaceNoProgress, after spaceNoProgressBatches batches that deleted
// events but freed no page in their own transaction; concurrent ingest
// refilling freed pages does not count against a run), and is deferred
// (SpaceDeferred) while
// this process holds a long read snapshot (the background integrity check
// or Backup), whose deletes could not be checkpointed.
//
// If every event left is protected the store stays full: ReclaimSpace
// reports ProtectedOnly, ingest keeps returning ErrFull, and an admin must
// raise MaxBytes or resolve and expire incidents. If no event is left at
// all and the used size is still above the high watermark (incidents,
// findings, audit and settings fill it) the outcome is SpaceOtherData.
//
// SizePolicy.Mode SizeRefuse switches size-based deletion off: at the cap
// new events are refused (the pre-v4 behaviour). The default is SizePrune.

// SizeMode selects what happens when the database nears Retention.MaxBytes.
type SizeMode string

const (
	SizePrune  SizeMode = "prune"  // delete oldest unprotected events (default)
	SizeRefuse SizeMode = "refuse" // delete nothing; refuse new events at the cap
)

// SizePolicy is the size-based retention policy. It is stored as one
// setting under a reserved key (PutSetting refuses the "store." prefix), so
// it can only be changed through SetSizePolicyAudited, which validates it
// and audits the change in the same transaction.
type SizePolicy struct {
	Mode    SizeMode
	HighPct int // start deleting at this percentage of MaxBytes (MinSizePct..MaxSizePct)
	LowPct  int // stop deleting at or below this percentage (MinSizePct..HighPct-1)
}

// Size policy bounds and default.
const (
	MinSizePct = 10
	MaxSizePct = 99
)

// DefaultSizePolicy applies until SetSizePolicyAudited is called.
var DefaultSizePolicy = SizePolicy{Mode: SizePrune, HighPct: 90, LowPct: 80}

// reservedSettingPrefix marks settings the store owns; PutSetting refuses them.
const reservedSettingPrefix = "store."

const (
	settingSizePolicy = reservedSettingPrefix + "size_policy"
	settingCleanClose = reservedSettingPrefix + "clean_close"
	settingFloorShare = reservedSettingPrefix + "floor_share"
)

// maxAuditDetail is the longest audit detail Audit accepts.
const maxAuditDetail = 256

// spaceAuditEvery bounds audit rows for runs that delete nothing (the store
// is full of protected evidence, or the mode is refuse): at most one per
// interval. Runs that delete events are always audited.
const spaceAuditEvery = time.Hour

// spaceRecentFloor is the youngest event age size-based retention may
// delete (tier 2 only), measured both from receipt and from commit. It is
// far longer than a batch takes to commit. A run shortens it, never below
// SpaceMinRecentFloor, when the events of the floor would take more than
// FloorSharePct of the cap (see FloorSharePct).
const spaceRecentFloor = 5 * time.Minute

// SpaceRecentFloor is the recent floor when it fits its share of the cap;
// SpaceMinRecentFloor is the shortest a run may make it (fixed: not a
// setting). One minute is still far longer than a batch takes to commit;
// findings citing events deleted inside it are recorded with a pruned
// evidence count (pruned.go).
const (
	SpaceRecentFloor    = spaceRecentFloor
	SpaceMinRecentFloor = time.Minute
)

// Recent-floor share bounds and default (see FloorSharePct).
const (
	DefaultFloorSharePct = 33
	MinFloorSharePct     = 5
	MaxFloorSharePct     = 50
)

// spaceFloorAuditKey rate-limits "retention.size.floor" audit rows in
// spaceAudited (not an outcome).
const spaceFloorAuditKey SpaceOutcome = "floor_warn"

// spaceNoProgressBatches: a run stops (SpaceNoProgress) after this many
// consecutive batches that deleted events but freed no page in their own
// write transaction. Progress is the run's own freeing, never the global
// used size: concurrent ingest refills freed pages between batches, and a
// run judged by the global size stopped while deletable events remained
// (v10 G1: 104 of 108 runs of a 2k events/s soak at a 1 GiB cap).
const spaceNoProgressBatches = 4

// spaceBatchHook, set only by tests, runs after each deletion batch (to
// write concurrently, as ingest does).
var spaceBatchHook func()

// globalCountHook, set only by tests, runs after the global evidence bound
// counted the links and before it releases any (to shrink an incident
// concurrently, as the per-incident budget does).
var globalCountHook func()

func validSizePolicy(p SizePolicy) bool {
	return (p.Mode == SizePrune || p.Mode == SizeRefuse) &&
		p.HighPct >= MinSizePct && p.HighPct <= MaxSizePct &&
		p.LowPct >= MinSizePct && p.LowPct < p.HighPct
}

func (p SizePolicy) encode() string {
	return string(p.Mode) + " " + strconv.Itoa(p.HighPct) + " " + strconv.Itoa(p.LowPct)
}

func decodeSizePolicy(v string) (SizePolicy, bool) {
	f := strings.Fields(v)
	if len(f) != 3 {
		return SizePolicy{}, false
	}
	hi, err1 := strconv.Atoi(f[1])
	lo, err2 := strconv.Atoi(f[2])
	p := SizePolicy{Mode: SizeMode(f[0]), HighPct: hi, LowPct: lo}
	if err1 != nil || err2 != nil || !validSizePolicy(p) {
		return SizePolicy{}, false
	}
	return p, true
}

// SizePolicy returns the current size policy. A stored value that does not
// validate (it can only get there by editing the file) is reported as
// DefaultSizePolicy and flagged in MaintStatus.SizePolicyInvalid.
func (s *SQLite) SizePolicy(ctx context.Context) (SizePolicy, error) {
	p, _, err := s.loadSizePolicy(ctx)
	return p, err
}

func (s *SQLite) loadSizePolicy(ctx context.Context) (SizePolicy, bool, error) {
	var v string
	found := false
	err := s.read(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, settingSizePolicy).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return classify(err, "read size policy")
		}
		found = true
		return nil
	})
	if err != nil {
		return SizePolicy{}, false, err
	}
	if !found {
		return DefaultSizePolicy, false, nil
	}
	p, ok := decodeSizePolicy(v)
	if !ok {
		return DefaultSizePolicy, true, nil
	}
	return p, false, nil
}

// SetSizePolicyAudited replaces the size policy (see SizePolicy for bounds)
// and appends the audit row e in the same transaction: if either fails,
// nothing changes (setSettingAudited). It is the only way to change the
// policy outside this package.
func (s *SQLite) SetSizePolicyAudited(ctx context.Context, p SizePolicy, e AuditEntry) error {
	if !validSizePolicy(p) {
		return fmt.Errorf("%w: size policy", ErrInvalid)
	}
	return s.setSettingAudited(ctx, settingSizePolicy, p.encode(), "set size policy", e, nil)
}

// setSizePolicy replaces the size policy without an audit row (tests).
func (s *SQLite) setSizePolicy(ctx context.Context, p SizePolicy) error {
	if !validSizePolicy(p) {
		return fmt.Errorf("%w: size policy", ErrInvalid)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`, settingSizePolicy, p.encode(), s.now().UnixNano())
		return classify(err, "set size policy")
	})
}

// FloorSharePct returns the share of Retention.MaxBytes (percent) the
// recent floor's events may take: when the measured volume (events
// committed within SpaceRecentFloor times bytes per event) exceeds it, a
// run warns (SpaceResult.FloorWarn, MaintStatus.SpaceFloorWarn, audit
// "retention.size.floor") and shortens the floor in proportion, never
// below SpaceMinRecentFloor, so a cap too small for the ingest rate does
// not leave the store refusing every event. Default DefaultFloorSharePct.
// A stored value that does not validate reads as the default.
func (s *SQLite) FloorSharePct(ctx context.Context) (int, error) {
	var v string
	found := false
	err := s.read(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, settingFloorShare).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return classify(err, "read floor share")
		}
		found = true
		return nil
	})
	if err != nil || !found {
		return DefaultFloorSharePct, err
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < MinFloorSharePct || n > MaxFloorSharePct {
		return DefaultFloorSharePct, nil
	}
	return n, nil
}

// SetFloorSharePctAudited sets FloorSharePct
// (MinFloorSharePct..MaxFloorSharePct) and appends the audit row e in the
// same transaction: if either fails, nothing changes.
func (s *SQLite) SetFloorSharePctAudited(ctx context.Context, pct int, e AuditEntry) error {
	if pct < MinFloorSharePct || pct > MaxFloorSharePct {
		return fmt.Errorf("%w: floor share", ErrInvalid)
	}
	return s.setSettingAudited(ctx, settingFloorShare, strconv.Itoa(pct), "set floor share", e, nil)
}

// setFloorSharePct sets FloorSharePct without an audit row (tests).
func (s *SQLite) setFloorSharePct(ctx context.Context, pct int) error {
	if pct < MinFloorSharePct || pct > MaxFloorSharePct {
		return fmt.Errorf("%w: floor share", ErrInvalid)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`, settingFloorShare, strconv.Itoa(pct), s.now().UnixNano())
		return classify(err, "set floor share")
	})
}

// SpaceOutcome names how a ReclaimSpace run ended (fixed vocabulary).
type SpaceOutcome string

const (
	SpaceBelowHigh     SpaceOutcome = "below_high"     // nothing to do
	SpaceReachedLow    SpaceOutcome = "reached_low"    // deleted down to the low watermark
	SpaceExhausted     SpaceOutcome = "exhausted"      // candidates exhausted between low and high, and the last refused batch (if any) fits: ingest continues
	SpaceProtectedOnly SpaceOutcome = "protected_only" // candidates exhausted at or above high: only protected events left
	SpaceRecentOnly    SpaceOutcome = "recent_only"    // candidates exhausted at or above high: events inside the recent floor take the largest share of the used size
	SpaceRefuseMode    SpaceOutcome = "refuse_mode"    // at or above high, mode is SizeRefuse: nothing deleted
	SpaceInterrupted   SpaceOutcome = "interrupted"    // context ended or a write failed mid-run
	SpaceBusy          SpaceOutcome = "busy"           // another run is in progress; this call did nothing
	SpaceNoProgress    SpaceOutcome = "no_progress"    // deleting did not lower the used size; the run stopped early
	SpaceDeferred      SpaceOutcome = "deferred"       // at or above high while a long read snapshot is held: nothing deleted yet
	SpaceOtherData     SpaceOutcome = "other_data"     // no event left to delete, still at or above high: incidents, findings, audit fill the cap
	SpaceForcedNoRoom  SpaceOutcome = "forced_no_room" // forced run (a refused batch did not fit) deleted every candidate and the batch still does not fit: ingest stays refused
)

// SpaceResult reports one ReclaimSpace run. Sizes are used bytes as defined
// for the quota (pages in use; see UsedBytes).
type SpaceResult struct {
	Outcome       SpaceOutcome
	Mode          SizeMode
	MaxBytes      int64
	HighBytes     int64
	LowBytes      int64
	BytesBefore   int64
	BytesAfter    int64
	EventsDeleted int64
	// Protected is the incident or finding evidence kept: ProtectedOld
	// (received before detect.MaxWindow, tier 1) plus ProtectedRecent
	// (tier 2). KnownProtected is the part behind the protected-prefix
	// skip, counted by earlier runs and not read again by this one.
	Protected       int64
	ProtectedOld    int64
	ProtectedRecent int64
	KnownProtected  int64
	RecentDeleted   int64 // of EventsDeleted, events younger than detect.MaxWindow (tier 2)
	// FreedBytes is the used size this run's deletes freed, measured inside
	// each batch's write transaction (unaffected by concurrent ingest, which
	// may refill the freed pages at once).
	FreedBytes int64
	Examined   int64 // events this run read from the receipt index
	Batches    int64

	// Forced is true when the run acted below the high watermark because
	// an events batch was refused as not fitting under the cap (ApplyBatch
	// records its size); LowBytes is then the run's target: the low
	// watermark, or lower so that batch fits (never below MinSizePct of
	// the cap).
	Forced bool
	// Early is true when the run started below the high watermark because
	// the used size grew fast enough to pass it before the next check
	// plus the last run's duration (see spaceGrowth); GrowthBytesPerSec
	// is the growth measured between the last two checks (0 when not
	// growing or not yet measured).
	Early             bool
	GrowthBytesPerSec int64
	// MaxBatch is the most events one of this run's batches could delete
	// (it grows while batches are quick; see spaceBatchTarget).
	MaxBatch int
	// RecentHeld is the events committed within the floor in force at the
	// end of a run that exhausted its candidates (what tier 2 must keep);
	// the outcome compares their estimated bytes with the evidence's and
	// the rest of the used size (see reclaimSpace).
	RecentHeld int64

	// The global evidence bound (evidence.go): EvidenceLinks is the
	// incident evidence links after the run (an estimate between counts),
	// EvidenceBudget the links EvidenceSharePct of the cap holds at
	// BytesPerEvent, EvidenceBound true when the links exceeded it at the
	// start of the run, and EvidenceReleased the links this run released.
	EvidenceLinks    int64
	EvidenceBudget   int64
	EvidenceSharePct int
	EvidenceBound    bool
	EvidenceReleased int64
	// EvidencePhase is the deepest phase of the global evidence bound this
	// run entered (EvidencePhaseNone..EvidencePhaseWhole).
	EvidencePhase int

	// The recent floor (see FloorSharePct): Floor is the floor this run
	// used (SpaceRecentFloor, or shorter when FloorWarn); FloorEvents
	// the events committed within SpaceRecentFloor, BytesPerEvent the
	// store's used bytes per event, FloorBytes their product, and
	// FloorSharePct the share of MaxBytes it may take. Zero on a
	// below_high run.
	Floor         time.Duration
	FloorEvents   int64
	BytesPerEvent int64
	FloorBytes    int64
	FloorSharePct int
	FloorWarn     bool
}

// MaintStatus is a snapshot of the store's maintenance state since Open:
// the open-time integrity check and size-based retention. Counts and fixed
// words only.
type MaintStatus struct {
	// Integrity is the state of this process's integrity check of the
	// database (see IntegrityState). IntegrityBackground is true when the
	// check ran after Open because the previous shutdown was clean.
	Integrity           IntegrityState
	IntegrityBackground bool
	IntegrityDuration   time.Duration
	IntegrityAt         time.Time // when the check finished (zero while running)

	SizeMode          SizeMode
	SizeHighPct       int
	SizeLowPct        int
	SizePolicyInvalid bool // the stored policy did not validate; the default is in force

	SpaceRuns          uint64 // runs that found the used size at or above the high watermark
	SpaceEventsDeleted uint64 // events deleted by size-based retention since Open
	SpaceLastRun       time.Time
	SpaceLastOutcome   SpaceOutcome
	SpaceLastDeleted   int64
	SpaceProtectedOnly bool // the last run found only protected events above the high watermark
	// SpaceRecentOnly: the last run found mostly events from inside the
	// recent floor above the high watermark (the cap is too small for the
	// ingest rate); exclusive with SpaceProtectedOnly.
	SpaceRecentOnly bool
	// The global evidence bound as of the last run that acted (see
	// SpaceResult): SpaceEvidenceLinks is the incident evidence links,
	// SpaceEvidenceBudget what the share allows, SpaceEvidenceBound true
	// when the links were over the budget (the bound is active; it cannot
	// release below GlobalEvidenceFloor per incident), and
	// SpaceEvidenceReleased the links released by it since Open.
	// Evidence released by the per-incident budget (as findings commit)
	// is counted in BudgetEvidenceReleased instead: the two are distinct
	// causes, and their sum is every link released since Open
	// (EvidenceReleased). Incidents' released_evidence counts both, over
	// their whole life.
	SpaceEvidenceLinks    int64
	SpaceEvidenceBudget   int64
	SpaceEvidenceSharePct int
	SpaceEvidenceBound    bool
	SpaceEvidenceReleased uint64
	// BudgetEvidenceReleased is the evidence links the per-incident
	// evidence budget released since Open (evidence.go), counted when the
	// batch that released them committed.
	BudgetEvidenceReleased uint64
	// The last run that acted: SpaceLastReleased is the evidence links it
	// released (0 when none), SpaceLastEvidencePhase the deepest phase of
	// the bound it entered (EvidencePhaseNone..EvidencePhaseWhole),
	// SpaceLastForced whether a refused batch forced it, and
	// SpaceLastFreedBytes the used size its own deletes freed.
	SpaceLastReleased      int64
	SpaceLastEvidencePhase int
	SpaceLastForced        bool
	SpaceLastFreedBytes    int64
	// SpaceLastEarly: the last run that acted started below the high
	// watermark because of the measured growth (SpaceResult.Early).
	SpaceLastEarly bool
	// SpaceForcedNoRoom: the last run was forced by a refused batch,
	// deleted every candidate, and the batch still does not fit (outcome
	// SpaceForcedNoRoom): ingest stays refused although the used size is
	// below the high watermark. Exclusive with SpaceProtectedOnly and
	// SpaceRecentOnly.
	SpaceForcedNoRoom bool
	// SpaceUsedBytes is the size the quota bounds (UsedBytes: pages in
	// use); SpaceMaxBytes is the cap.
	SpaceUsedBytes int64
	SpaceMaxBytes  int64
	// SpaceFileBytes is the database file's size (pages in use and free)
	// and SpaceWALBytes the WAL file's. Their sum is the disk the database
	// takes; it can exceed SpaceMaxBytes (free pages are reused, the WAL
	// is reset at checkpoints).
	SpaceFileBytes int64
	SpaceWALBytes  int64
	// SpaceSizesAt is when the three sizes above were read. MaintStatus
	// reads them again when they are older than liveSizesEvery (one short
	// read transaction and a file stat), so they follow the store between
	// size runs; zero when no reading succeeded yet.
	SpaceSizesAt time.Time

	// Evidence kept by the last run that acted, by tier (see SpaceResult).
	SpaceProtectedOld    int64
	SpaceProtectedRecent int64
	// The recent floor as of the last run that acted (see FloorSharePct):
	// SpaceFloorWarn is true when the floor's events did not fit
	// SpaceFloorSharePct of the cap; SpaceFloor is the floor in force
	// (shorter than SpaceRecentFloor when shortened).
	SpaceFloor         time.Duration
	SpaceFloorWarn     bool
	SpaceFloorBytes    int64
	SpaceFloorEvents   int64
	SpaceBytesPerEvent int64
	SpaceFloorSharePct int
}

// MaintStatus returns the maintenance snapshot. Safe for concurrent use.
func (s *SQLite) MaintStatus() MaintStatus {
	s.refreshLiveSizes()
	s.msMu.Lock()
	m := s.ms
	s.msMu.Unlock()
	m.BudgetEvidenceReleased = s.budgetReleased.Load()
	return m
}

// EvidenceReleased is every evidence link released from protection since
// Open: by the per-incident budget and by the global evidence share.
func (m MaintStatus) EvidenceReleased() uint64 {
	return satAddU(m.BudgetEvidenceReleased, m.SpaceEvidenceReleased)
}

// satAddU is a+b saturating at math.MaxUint64.
func satAddU(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

// ReclaimSpace runs size-based retention once (see the package comment
// above SizeMode). It is cheap when the used size is below the high
// watermark (one read transaction). Only one run proceeds at a time; a
// concurrent call returns Outcome SpaceBusy at once. On ctx end or a write
// error it returns the counts so far with the error. Each run that acts is
// audited (action "retention.size", actor "system").
func (s *SQLite) ReclaimSpace(ctx context.Context) (SpaceResult, error) {
	if s.closed.Load() {
		return SpaceResult{}, ErrClosed
	}
	if !s.spaceMu.TryLock() {
		return SpaceResult{Outcome: SpaceBusy}, nil
	}
	defer s.spaceMu.Unlock()
	return s.reclaimSpace(ctx)
}

// usedNow measures used bytes in its own read transaction.
func (s *SQLite) usedNow(ctx context.Context) (int64, error) {
	z, err := s.sizesNow(ctx)
	return z.used, err
}

func (s *SQLite) sizesNow(ctx context.Context) (sizes, error) {
	var z sizes
	err := s.read(ctx, func(tx *sql.Tx) error {
		var err error
		z, err = readSizes(ctx, tx)
		return err
	})
	return z, err
}

// checkpoint copies the WAL into the database (PASSIVE: never waits) and,
// when no long read snapshot of this process is held, resets and truncates
// it (TRUNCATE with a zero busy timeout, so a reader in progress makes it
// give up at once instead of holding the writer). Best effort.
func (s *SQLite) checkpoint(ctx context.Context) {
	if s.closed.Load() {
		return
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed.Load() || s.w == nil || s.corrupt.Load() {
		return
	}
	conn, err := s.w.Conn(ctx)
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`)
	if s.snapHolders.Load() > 0 {
		return
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout=0`); err != nil {
		return
	}
	_, _ = conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	if _, err := conn.ExecContext(context.Background(), `PRAGMA busy_timeout=`+strconv.Itoa(busyTimeoutMS)); err != nil {
		// The writer must not keep a zero busy timeout: drop the
		// connection so the next one is configured afresh.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}
}

// ---- high-watermark backstop (v20, gate r13) ----
//
// Size retention runs at the engine's check interval, earlier when the
// measured growth says the store would pass the high watermark before the
// next check (spaceGrowth), and at once when a batch is refused at the cap.
// r13: one check under-read the growth and a tick came late, so the used
// size went from below the high watermark to the cap between two checks
// (149 s without a run at 1.75 MB/s; 1,358 events refused). The backstop
// needs no estimate: ApplyBatch already reads the used size after each
// events batch (the quota check), and the first batch that leaves it at or
// above the high watermark wakes the engine's space loop (SpaceWake). It
// costs one atomic load and compare per batch; it fires once, and is armed
// again only by a check that finds (or a run that leaves) the used size
// below the high watermark, so a store that cannot get below it (only
// protected evidence left, a held snapshot) does not start a run per
// batch. Refuse mode deletes nothing and is never woken.

// SpaceWake delivers a signal when a committed events batch left the used
// size at or above the high watermark since the last check (see above).
// The engine's space loop starts a check on it.
func (s *SQLite) SpaceWake() <-chan struct{} { return s.spaceWake }

// armSpaceBackstop records the high watermark of the policy in force and
// arms the backstop when used is below it (prune mode with a cap only).
func (s *SQLite) armSpaceBackstop(pol SizePolicy, used, high int64) {
	if pol.Mode != SizePrune || high <= 0 {
		s.spaceHighPct.Store(0)
		s.spaceArmed.Store(false)
		return
	}
	s.spaceHighPct.Store(int32(pol.HighPct))
	if used < high {
		s.spaceArmed.Store(true)
	}
}

// noteSpaceUsed is called after an events batch committed with used, the
// used size the quota check read inside its transaction.
func (s *SQLite) noteSpaceUsed(used int64) {
	pct := int64(s.spaceHighPct.Load())
	if pct <= 0 || used <= 0 {
		return
	}
	maxB := s.ret.Load().MaxBytes
	if maxB <= 0 || used < maxB/100*pct || !s.spaceArmed.CompareAndSwap(true, false) {
		return
	}
	s.spaceWoken.Add(1)
	select {
	case s.spaceWake <- struct{}{}:
	default:
	}
}

// noteSpaceNeed records the growth of an events batch ApplyBatch refused
// as not fitting under the cap (the largest since the last run).
func (s *SQLite) noteSpaceNeed(n int64) {
	n = max(n, 1)
	for {
		old := s.spaceNeed.Load()
		if old >= n || s.spaceNeed.CompareAndSwap(old, n) {
			return
		}
	}
}

func (s *SQLite) reclaimSpace(ctx context.Context) (res SpaceResult, err error) {
	// A batch refused since the last run forces this one (see SE-1 in
	// noteSpaceNeed's caller): taken now, so a later refusal forces the
	// next run again.
	need := s.spaceNeed.Swap(0)
	ret, err := s.Retention(ctx)
	if err != nil {
		return res, err
	}
	pol, invalid, err := s.loadSizePolicy(ctx)
	if err != nil {
		return res, err
	}
	res.Mode, res.MaxBytes = pol.Mode, ret.MaxBytes
	res.HighBytes = ret.MaxBytes / 100 * int64(pol.HighPct)
	res.LowBytes = ret.MaxBytes / 100 * int64(pol.LowPct)
	z, err := s.sizesNow(ctx)
	if err != nil {
		return res, err
	}
	used := z.used
	res.BytesBefore, res.BytesAfter = used, used
	defer func() { s.recordSpace(pol, invalid, &res, z) }()
	// Runs after the deletes' size refresh below (defers run last first):
	// the backstop is armed again only once the used size is below the
	// high watermark.
	defer func() { s.armSpaceBackstop(pol, z.used, res.HighBytes) }()
	now := s.now()
	// The growth since the last check: a store filling faster than one
	// check interval plus one run can absorb starts its run now, below
	// the high watermark (v12 G4: the cap was reached while a run that
	// started at the high watermark was still deleting).
	margin, rate := s.growth.margin(now, used, res.HighBytes-res.LowBytes)
	res.GrowthBytesPerSec = rate
	if pol.Mode != SizePrune {
		margin = 0 // nothing is deleted in refuse mode: no early run
	}
	// fit is the used size at which the refused batch fits under the cap.
	fit := int64(math.MaxInt64)
	if need > 0 && ret.MaxBytes > 0 {
		fit = max(ret.MaxBytes-need, ret.MaxBytes/100*MinSizePct)
	}
	// trigger is where the run starts: the high watermark, less the
	// growth expected before the next check and the run (margin).
	trigger := res.HighBytes - margin
	if ret.MaxBytes <= 0 || (used < trigger && used <= fit) {
		res.Outcome = SpaceBelowHigh
		return res, nil
	}
	if used < res.HighBytes {
		res.Forced = used > fit
		res.Early = !res.Forced
	}
	if fit < res.LowBytes {
		res.LowBytes = fit
	}
	runStart := now
	defer func() {
		if res.Outcome != SpaceBusy && res.Outcome != SpaceBelowHigh {
			// After the deletes' size refresh (see above): z.used is
			// the used size the run left.
			after := int64(-1)
			if res.EventsDeleted > 0 {
				after = z.used
			}
			end := s.now()
			s.growth.ran(end.Sub(runStart), end, after)
		}
	}()
	// over reports whether the run must keep deleting: at or above the
	// start trigger, or the refused batch still does not fit.
	over := func(u int64) bool { return u >= trigger || u > fit }
	res.Floor = spaceRecentFloor
	share, err := s.FloorSharePct(ctx)
	if err != nil {
		return res, err
	}
	if err := s.planFloor(ctx, now, used, share, &res); err != nil {
		return res, err
	}
	s.auditFloor(&res)
	if pol.Mode == SizeRefuse {
		res.Outcome = SpaceRefuseMode
		s.auditSpace(&res)
		return res, nil
	}
	if s.snapHolders.Load() > 0 {
		// Deletes made while a long snapshot is held could not be
		// checkpointed past it; wait for it to end (the engine retries
		// every SpaceEvery and on every full commit).
		res.Outcome = SpaceDeferred
		s.auditSpace(&res)
		return res, nil
	}
	res.Outcome = SpaceInterrupted
	defer func() {
		if res.EventsDeleted > 0 {
			s.checkpoint(ctx)
			if nz, err := s.sizesNow(ctx); err == nil {
				z = nz
			}
			// May go below 0 between counts: eventsEstimate adds the
			// events committed since the count.
			s.marks.scan.count -= res.EventsDeleted
		}
		s.auditSpace(&res)
	}()
	// The global evidence bound runs first: what it releases becomes a
	// candidate for this run (its noteLate rewinds the skip below).
	if err := s.globalEvidence(ctx, now, &res); err != nil {
		return res, err
	}
	// Tier 1 keeps every event of the last detect.MaxWindow (rules may
	// still cite them). Only if that is not enough to get below the high
	// watermark does tier 2 go down to the recent floor (res.Floor); tier
	// 2 also keeps events committed within the floor (idCap), so an event
	// that waited in the engine's retry loop is not deleted as it commits.
	// Tier 1 events are older than any rule window by receipt (a backfill
	// of old logs at the cap must not stall on commit age); a late finding
	// citing one is still recorded (pruned.go).
	idCap := s.marks.capAt(now.Add(-res.Floor))
	tierCap := [2]int64{math.MaxInt64, idCap}
	cut1 := now.Add(-detect.MaxWindow).UnixNano()
	stalled := 0
	// The scan starts at the protected-prefix skip (spaceScan): every
	// event at or before it is evidence, examined by an earlier run, so a
	// run's cost follows what it can delete, not what it must keep.
	sc := &s.marks.scan
	if err := s.prepareScan(ctx, now, sc); err != nil {
		return res, err
	}
	sc.fold(cut1)
	res.KnownProtected = sc.knownOld + sc.knownRecent()
	res.ProtectedOld, res.ProtectedRecent = sc.knownOld, sc.knownRecent()
	res.Protected = res.KnownProtected
	curR, curID := int64(-1<<63), int64(0)
	if sc.valid {
		curR, curID = sc.r, sc.id
	}
	extending := true
	// Batches start at retentionEventBatch deletes and double, up to
	// spaceBatchMax, while each one frees pages and commits within
	// spaceBatchTarget (halving when one takes over twice that): a batch
	// of deletes from the random-order indexes writes far fewer pages per
	// event when it is larger (v12 G4: 1.6 WAL pages per event at 1,000,
	// 0.2 at 8,000). A batch never asks for many more deletes than the
	// estimated events between the used size and the target.
	res.MaxBatch = retentionEventBatch
	batchMax := retentionEventBatch
	// Tier 2 continues from where tier 1 stopped: tier 1 ends only when it
	// has scanned every older candidate, so nothing is scanned twice and
	// Protected counts each kept event once.
	for tier, cutoff := range []int64{cut1, now.Add(-res.Floor).UnixNano()} {
		if tier == 1 && !over(used) {
			break
		}
		for i := 0; i < maxRetentionSteps; i++ {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			var b sizeBatchOut
			var freed int64
			lim := batchMax
			if res.BytesPerEvent > 0 && used > res.LowBytes {
				want := (used-res.LowBytes)/res.BytesPerEvent + 1
				lim = int(min(max(want+want/8, retentionEventBatch), int64(batchMax)))
			}
			res.MaxBatch = max(res.MaxBatch, lim)
			var held time.Time
			var took time.Duration
			err := s.writeThen(ctx, func(tx *sql.Tx) error {
				held = time.Now()
				// The batch's own effect on the used size, measured
				// inside its write transaction (no other write can
				// interleave): progress is judged by what this run
				// frees, not by the global used size, which ingest
				// refills meanwhile (v10 G1).
				// Bounded statements, unwatched (see sizeBatch).
				sctx := context.WithoutCancel(ctx)
				z0, err := readSizes(sctx, tx)
				if err != nil {
					return err
				}
				b, err = sizeBatch(sctx, tx, cutoff, tierCap[tier], curR, curID, extending, math.MinInt64, lim)
				if err != nil {
					return err
				}
				freed = 0
				if b.deleted > 0 {
					z1, err := readSizes(sctx, tx)
					if err != nil {
						return err
					}
					freed = z0.used - z1.used
				}
				// Before the commit: an uncertain commit (the delete
				// may have landed) must not leave a later finding
				// citing these events refused as unknown evidence. A
				// false entry only turns that refusal into a counted
				// gap (pruned.go).
				s.pruned.add(b.keys)
				return nil
			}, func() {
				took = time.Since(held)
				sc.extend(&b)
			})
			if err != nil {
				return res, err
			}
			curR, curID, extending = b.lastR, b.lastID, b.extending
			switch {
			case b.deleted > 0 && freed > 0 && took < spaceBatchTarget && lim == batchMax:
				batchMax = min(batchMax*2, spaceBatchMax)
			case took > 2*spaceBatchTarget:
				batchMax = max(batchMax/2, retentionEventBatch)
			}
			res.Batches++
			res.Examined += b.scanned
			res.EventsDeleted += b.deleted
			res.Protected += b.protected
			if tier == 1 {
				res.RecentDeleted += b.deleted
				res.ProtectedRecent += b.protected
			} else {
				res.ProtectedOld += b.protected
			}
			if spaceBatchHook != nil {
				spaceBatchHook()
			}
			if b.deleted > 0 {
				res.FreedBytes += max(freed, 0)
				if used, err = s.usedNow(ctx); err != nil {
					return res, err
				}
				res.BytesAfter = used
				if used <= res.LowBytes {
					res.Outcome = SpaceReachedLow
					return res, nil
				}
				if freed > 0 {
					stalled = 0
				} else if stalled++; stalled >= spaceNoProgressBatches {
					res.Outcome = SpaceNoProgress
					return res, nil
				}
			}
			if !b.more {
				break
			}
		}
	}
	if res.EventsDeleted == 0 {
		// Nothing deleted: ingest may have grown the store meanwhile.
		if used, err = s.usedNow(ctx); err != nil {
			return res, err
		}
		res.BytesAfter = used
	}
	// Events still held back are evidence (Protected) or recent ones
	// (committed within the floor in force). The outcome names what fills
	// the store, so the admin is pointed the right way: recent events (the
	// cap is too small for the ingest rate) only when their bytes are the
	// largest share of the used size (v10 P8-5: one recent event among a
	// store of evidence read recent_only), evidence when it is there,
	// otherwise other data.
	//
	// The shares are estimated per stored row (events, findings and
	// incidents), not per event: a store filled by findings and incidents
	// with one event left would otherwise charge the whole used size to
	// that event.
	res.RecentHeld = s.marks.committedSince(now.Add(-res.Floor))
	// Events: the last count, less what size runs deleted since (this
	// one included), plus what committed since it (commit marks); never
	// fewer than the events this run held back.
	var perRow int64
	// The events held back are in the store whatever the estimate says.
	evRows := max(s.eventsEstimate()-res.EventsDeleted, res.RecentHeld, res.Protected)
	if rows := evRows + sc.findCount + sc.incCount; rows > 0 {
		perRow = used / rows
	}
	recentB, protB := mulSat(res.RecentHeld, perRow), mulSat(res.Protected, perRow)
	otherB := max(used-recentB-protB, 0)
	switch {
	case used < res.HighBytes && used > fit:
		// A forced run (the refused batch does not fit) that deleted every
		// candidate and still has no room: ingest stays refused, so this
		// must not read as exhausted ("ingest continues"; v10 P8-6).
		res.Outcome = SpaceForcedNoRoom
	case used < res.HighBytes:
		res.Outcome = SpaceExhausted
	case recentB > 0 && recentB >= protB && recentB >= otherB:
		res.Outcome = SpaceRecentOnly
	case res.Protected > 0:
		res.Outcome = SpaceProtectedOnly
	default:
		// Nothing protected and the recent events a minor share: the cap
		// is filled by other data (incidents, findings, audit, settings).
		res.Outcome = SpaceOtherData
	}
	return res, nil
}

// mulSat is a*b for non-negative counts, saturating at math.MaxInt64.
func mulSat(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
}

// globalTargetPct is the share of the evidence budget a release trims to.
const globalTargetPct = 90

// Phases of the global evidence bound (SpaceResult.EvidencePhase,
// MaintStatus.SpaceLastEvidencePhase), in the order a run enters them.
const (
	EvidencePhaseNone   = 0 // the links were within the budget (or not evaluated)
	EvidencePhaseMiddle = 1 // middle evidence of the largest incidents trimmed to a common level
	EvidencePhaseEnds   = 2 // whole incidents, lowest severity and oldest first, down to their first and newest event and anchors
	EvidencePhaseWhole  = 3 // whole incidents' evidence released entirely (incident and finding rows keep their counts)
)

// globalEvidence enforces the global evidence bound (evidence.go) in a
// run that acts, after planFloor (it needs BytesPerEvent). The links are
// estimated from the last count plus the net links committed since; they
// are counted again (one walk of incident_events) when the estimate is
// over the budget, or every spaceCountEvery. Over the budget, every
// incident above the common keep level (never below GlobalEvidenceFloor)
// releases its middle evidence, largest and oldest first, in bounded
// write transactions, at most globalReleaseMax links per run.
func (s *SQLite) globalEvidence(ctx context.Context, now time.Time, res *SpaceResult) error {
	sc := &s.marks.scan
	res.EvidenceSharePct = s.evidenceShare()
	if res.BytesPerEvent <= 0 || s.noGlobalEvidence {
		return nil
	}
	res.EvidenceBudget = res.MaxBytes / 100 * int64(res.EvidenceSharePct) / res.BytesPerEvent
	ns := now.UnixNano()
	fresh := sc.linksSeen && ns >= sc.linksAt && ns-sc.linksAt < int64(spaceCountEvery)
	est := sc.links + s.evLinkDelta.Load()
	res.EvidenceLinks = est
	if fresh && (est <= res.EvidenceBudget || sc.linksStuck) {
		res.EvidenceBound = est > res.EvidenceBudget
		return nil
	}
	var total int64
	var over []incLinks
	delta := s.evLinkDelta.Swap(0)
	err := s.read(ctx, func(tx *sql.Tx) error {
		var err error
		total, over, err = evidenceLinks(ctx, tx)
		return err
	})
	if err != nil {
		s.evLinkDelta.Add(delta)
		return err
	}
	sc.links, sc.linksAt, sc.linksSeen, sc.linksStuck = total, ns, true, false
	if globalCountHook != nil {
		globalCountHook()
	}
	res.EvidenceLinks = total
	if total <= res.EvidenceBudget {
		return nil
	}
	res.EvidenceBound = true
	res.EvidencePhase = EvidencePhaseMiddle
	var overSum int64
	for _, c := range over {
		overSum += c.n
	}
	// Release down to globalTargetPct of the budget, so the links
	// committed next do not send every following run back to a count.
	keep := globalKeepLevel(over, total-overSum, res.EvidenceBudget/100*globalTargetPct)
	i := 0
	for i < len(over) && over[i].n > keep && res.EvidenceReleased < globalReleaseMax {
		if err := ctx.Err(); err != nil {
			return err
		}
		var got, minR int64
		start := i
		err := s.writeThen(ctx, func(tx *sql.Tx) error {
			got, minR, i = 0, math.MaxInt64, start
			for i < len(over) && over[i].n > keep && got < globalReleaseBatch {
				k, r, err := releaseMiddle(ctx, tx, over[i].id, keep, globalReleaseBatch-got)
				if err != nil {
					return err
				}
				got += k
				minR = min(minR, r)
				over[i].n -= k
				if over[i].n <= keep || k == 0 {
					i++
				}
			}
			if minR != math.MaxInt64 {
				// Before the commit, as for pruned identities: a false
				// rewind costs one rescan, a missed one keeps released
				// events behind the skip.
				s.marks.noteLate(minR)
			}
			return nil
		}, nil)
		if err != nil {
			return err
		}
		res.EvidenceReleased += got
		sc.links -= got
		if got == 0 {
			break
		}
	}
	// Whole incidents (v9, ER-1): many small incidents (one per made-up
	// account name) each hold no more than the floor, so trimming to the
	// common level cannot get the evidence under the share. Release whole
	// incidents' evidence, lowest severity first, within a severity
	// resolved, then acknowledged, then open incidents, oldest first (the
	// newest open high and critical incidents last): first down to their first
	// and newest event plus the anchors of their finding rows, then, if
	// still over, entirely (the incident and finding rows keep their
	// counts). Protected evidence can then never fill the cap.
	target := res.EvidenceBudget / 100 * globalTargetPct
	for _, ends := range []bool{true, false} {
		if s.liveLinks() <= target || res.EvidenceReleased >= globalReleaseMax {
			break
		}
		res.EvidencePhase = EvidencePhaseWhole
		if ends {
			res.EvidencePhase = EvidencePhaseEnds
		}
		if err := s.releaseByPriority(ctx, res, target, ends); err != nil {
			return err
		}
	}
	res.EvidenceLinks = sc.links + s.evLinkDelta.Load()
	if res.EvidenceReleased == 0 {
		// Nothing above the level (incidents at the floor fill the
		// share): do not walk every link again on each run until the
		// next count.
		sc.linksStuck = true
	}
	return nil
}

// liveLinks is the incident evidence links now: the run's count less what
// it released, plus the net links committed since the count (ingest adds
// links and the per-incident budget releases them while a run proceeds;
// v10 P8-2: a release decided on the count alone over-released after a
// concurrent shrink). Guarded by spaceMu.
func (s *SQLite) liveLinks() int64 {
	return s.marks.scan.links + s.evLinkDelta.Load()
}

// releaseByPriority is a whole-incident phase of the global evidence
// bound (globalEvidence): it walks incidents by severity, then status
// (resolved, acknowledged, open), then id (lowest severity, oldest first;
// see prioCursor), releasing their evidence (releaseWhole with
// ends) until the links are at target, globalReleaseMax links were
// released or globalScanMax incidents examined, in bounded write
// transactions.
//
// The walk reads windows of globalScanBatch incidents, empty or not, so
// one transaction and one call step over a bounded number of incidents
// (v14, C9-1 follow-up: the walk skipped incidents without relevant
// evidence inside one statement, so one call could step over the whole
// empty history under the writer lock). Each phase keeps its position
// across runs (spaceScan.relCur) and resumes there; at the end of the
// incidents it wraps around to the lowest severity and stops where the
// run began. Within one full cycle the order stays severity, status, then
// age; an incident that appears, gains evidence or changes status behind
// the position waits for the next cycle.
func (s *SQLite) releaseByPriority(ctx context.Context, res *SpaceResult, target int64, ends bool) error {
	sc := &s.marks.scan
	cur := &sc.relCur[0]
	if ends {
		cur = &sc.relCur[1]
	}
	start := *cur
	hiGrp, hiID := int64(math.MaxInt64), int64(math.MaxInt64) // the walk's upper end (inclusive)
	wrapped := false
	examined := 0
	for s.liveLinks() > target && res.EvidenceReleased < globalReleaseMax && examined < globalScanMax {
		if err := ctx.Err(); err != nil {
			return err
		}
		need := min(s.liveLinks()-target, globalReleaseMax-res.EvidenceReleased)
		var got, minR, nGrp, nID int64
		var seen, rowsRead int
		err := s.writeThen(ctx, func(tx *sql.Tx) error {
			got, minR, nGrp, nID, seen, rowsRead = 0, math.MaxInt64, cur.grp, cur.id, 0, 0
			batch, err := releaseWindow(ctx, tx, ends, *cur, prioCursor{hiGrp, hiID}, globalScanBatch)
			if err != nil {
				return err
			}
			rowsRead = len(batch)
			for _, b := range batch {
				if b[2] != 0 {
					lim := min(globalReleaseBatch-got, need-got)
					if lim <= 0 {
						break
					}
					k, r, err := releaseWhole(ctx, tx, b[0], ends, lim)
					if err != nil {
						return err
					}
					got += k
					minR = min(minR, r)
					if k == lim {
						break // possibly more left in this incident: the next batch starts at it
					}
				}
				nGrp, nID = b[1], b[0]
				seen++
			}
			if minR != math.MaxInt64 {
				s.marks.noteLate(minR) // before the commit, as in globalEvidence
			}
			return nil
		}, nil)
		if err != nil {
			return err
		}
		res.EvidenceReleased += got
		sc.links -= got
		cur.grp, cur.id = nGrp, nID
		examined += seen
		if seen == rowsRead && rowsRead < globalScanBatch {
			// The end of the walk's range.
			if !wrapped && (start != prioCursor{}) {
				wrapped = true
				*cur = prioCursor{}
				hiGrp, hiID = start.grp, start.id
				continue
			}
			*cur = prioCursor{} // a full cycle: the next run starts from the lowest severity (resolved first)
			break
		}
		if seen == 0 && got == 0 {
			break // no progress possible in this run
		}
	}
	return nil
}

// prioCursor is a position in the release order of incidents: severity,
// then status (resolved, acknowledged, open), then id. grp numbers the
// (severity, status) groups in that order (prioGroup); every incident at or
// before the position has been examined in the current cycle. The zero
// value is the start.
type prioCursor struct{ grp, id int64 }

// releaseStatuses is the release order of statuses within one severity
// (v17 RC-STORE-3): a resolved incident's evidence goes before an
// acknowledged one's, and an open incident's last. Severity still comes
// first: a lower-severity open incident is released before a
// higher-severity resolved one.
var releaseStatuses = [...]Status{StatusResolved, StatusAck, StatusOpen}

// Severity bounds of the incidents table (CHECK(severity BETWEEN 1 AND 5)).
const (
	minIncidentSev = 1
	maxIncidentSev = 5
	maxPrioGroup   = (maxIncidentSev-minIncidentSev)*int64(len(releaseStatuses)) + int64(len(releaseStatuses))
)

// prioGroup is the release group of a severity and status rank (1-based).
func prioGroup(sev int64, rank int) int64 {
	return (sev-minIncidentSev)*int64(len(releaseStatuses)) + int64(rank) + 1
}

// groupParts is prioGroup's inverse.
func groupParts(g int64) (sev int64, st Status) {
	return (g-1)/int64(len(releaseStatuses)) + minIncidentSev, releaseStatuses[(g-1)%int64(len(releaseStatuses))]
}

// releaseWindow returns the next incidents after cur, up to and including
// hi, in release order (prioCursor), at most n, each with whether it holds
// evidence the phase can release ([id, group, has]). Each (severity,
// status) group is one range of incidents_sev_status on all three columns,
// read in id order, so no window re-reads the incidents before the cursor.
func releaseWindow(ctx context.Context, tx *sql.Tx, ends bool, cur, hi prioCursor, n int) ([][3]int64, error) {
	var out [][3]int64
	add := func(g, lo, up int64, bounded bool) error {
		sev, st := groupParts(g)
		where, args := releaseWhereOpen, []any{sev, string(st), lo}
		if bounded {
			where, args = releaseWhereBounded, append(args, up)
		}
		rows, err := tx.QueryContext(ctx, releaseWindowSQL(ends, where), append(args, n-len(out))...)
		if err != nil {
			return classify(err, "select incidents to release")
		}
		defer rows.Close()
		for rows.Next() {
			var id, has int64
			if err := rows.Scan(&id, &has); err != nil {
				return classify(err, "select incidents to release")
			}
			out = append(out, [3]int64{id, g, has})
		}
		return classify(rows.Err(), "select incidents to release")
	}
	last := min(hi.grp, maxPrioGroup)
	for g := max(cur.grp, 1); g <= last && len(out) < n; g++ {
		lo := int64(0)
		if g == cur.grp {
			lo = cur.id
		}
		if err := add(g, lo, hi.id, g == hi.grp); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// The two range conditions of releaseWindow (constants, never input).
const (
	releaseWhereOpen    = `i.severity=? AND i.status=? AND i.id>?`
	releaseWhereBounded = `i.severity=? AND i.status=? AND i.id>? AND i.id<=?`
)

// releaseWindowSQL renders one range of releaseWindow; where is one of its
// constant conditions, never input.
func releaseWindowSQL(ends bool, where string) string {
	has := `EXISTS(SELECT 1 FROM incident_events ie WHERE ie.incident_id=i.id)`
	if ends {
		has = `EXISTS(SELECT 1 FROM incident_events ie WHERE ie.incident_id=i.id AND ie.anchor=0
  AND ie.event_id>(SELECT min(event_id) FROM incident_events WHERE incident_id=i.id)
  AND ie.event_id<(SELECT max(event_id) FROM incident_events WHERE incident_id=i.id))`
	}
	return `SELECT i.id, ` + has + ` FROM incidents i INDEXED BY incidents_sev_status WHERE ` + where +
		` ORDER BY i.id LIMIT ?`
}

// spaceScan is what size retention remembers between runs (guarded by
// SQLite.spaceMu).
//
// The protected-prefix skip: while valid, every event whose (received, id)
// is at or before (r, id) was examined by a run and found to be incident or
// finding evidence (or was deleted). A run starts its scan after it, so the
// evidence of a store full of incidents is read once, not on every run
// (v7: a full store re-scanned every protected row each run and kept a CPU
// core busy). Evidence stops being evidence when its incident is
// deleted (age retention of resolved incidents) or when the per-incident
// evidence budget releases it (evidence.go; ApplyBatch reports the lowest
// receipt time released through commitMarks.noteLate, which rewinds the
// skip like a late commit); events behind the skip can appear only by
// committing late (a batch that waited in the engine, a clock step). So the skip is dropped, and the next scan starts from the
// oldest event, when:
//   - the incidents table lost a row since the skip was last checked
//     (incCount, incSeq: ids are AUTOINCREMENT and sqlite_sequence holds
//     the highest id ever assigned, which never goes down, so a count
//     that grew by less than it means a delete);
//   - spaceSkipMaxAge passed since the skip was started, or the clock went
//     back.
//
// When an event committed since the previous run was received at or
// before the skip (commitMarks.takeLate), the skip is moved back to just
// before that receipt time instead (rewind), so only the evidence after
// it is read again: events that waited in the engine while the store was
// full commit late, and a full rescan for each would repeat the cost this
// skip removes. A late event older than the evidence already counted as
// tier 1 (knownOld) drops the skip.
//
// A stale skip can only keep an event longer than needed, never delete one
// that must be kept: every delete still checks the evidence links in the
// same transaction, and the foreign keys refuse it otherwise.
type spaceScan struct {
	valid     bool
	r, id     int64
	started   int64 // Unix ns when the skip was (re)started
	incCount  int64
	incSeq    int64
	knownOld  int64        // evidence behind the skip received before the tier 1 cutoff of the last run
	oldMaxR   int64        // newest receipt time folded into knownOld
	chunks    []knownChunk // the rest, in receipt order, for per-tier counts and rewinds
	count     int64        // events in the store at countAt (bytes-per-event estimate)
	findCount int64        // finding rows at countAt (outcome naming, see reclaimSpace)
	countAt   int64
	countSeen bool
	// Global evidence bound (globalEvidence): incident evidence links at
	// linksAt, minus what runs released since; linksStuck when the last
	// count found nothing above the keep level.
	links      int64
	linksAt    int64
	linksSeen  bool
	linksStuck bool
	// relCur is where each whole-incident phase of the global evidence
	// bound resumes (releaseByPriority): [0] whole, [1] ends.
	relCur [2]prioCursor
}

// knownChunk is evidence behind the skip: n events received between minR
// and maxR.
type knownChunk struct{ minR, maxR, n int64 }

// spaceSkipMaxAge bounds how long a skip is trusted before a run scans
// from the oldest event again (a full scan is set-based and costs a short
// index walk per protected event).
const spaceSkipMaxAge = time.Hour

// spaceKnownChunks bounds the per-tier bookkeeping of the skip: beyond it
// the two oldest chunks are merged (a merged chunk counts as recent until
// its newest event leaves the tier 2 window).
const spaceKnownChunks = 4096

// spaceScanBatch is the most events one batch examines; at most
// retentionEventBatch of them are deleted per batch (one short write
// transaction).
const spaceScanBatch = 4096

// Size retention's batch growth (see reclaimSpace): a batch may delete up
// to spaceBatchMax events, and doubles from retentionEventBatch while each
// one commits within spaceBatchTarget. The bound keeps one batch's writer
// lock hold near an ingest batch's (the engine's busy batches hold up to
// 5,000 events).
const spaceBatchMax = 16 * retentionEventBatch

// spaceBatchTarget is a variable only so tests can pin the growth.
var spaceBatchTarget = 150 * time.Millisecond

func (sc *spaceScan) knownRecent() int64 {
	var n int64
	for _, c := range sc.chunks {
		n += c.n
	}
	return n
}

// fold moves chunks received before cut1 into knownOld.
func (sc *spaceScan) fold(cut1 int64) {
	i := 0
	for i < len(sc.chunks) && sc.chunks[i].maxR < cut1 {
		sc.knownOld += sc.chunks[i].n
		sc.oldMaxR = max(sc.oldMaxR, sc.chunks[i].maxR)
		i++
	}
	sc.chunks = append(sc.chunks[:0], sc.chunks[i:]...)
}

func (sc *spaceScan) reset(now int64) {
	sc.valid, sc.r, sc.id, sc.started = false, 0, 0, now
	sc.knownOld, sc.oldMaxR, sc.chunks = 0, math.MinInt64, sc.chunks[:0]
}

// rewind moves the skip back to just before receipt time late (see
// spaceScan), dropping the chunks after it; it reports false when the
// skip must be dropped instead.
func (sc *spaceScan) rewind(late int64) bool {
	if late <= sc.oldMaxR || late == math.MinInt64 {
		return false
	}
	p := late - 1
	for len(sc.chunks) > 0 && sc.chunks[len(sc.chunks)-1].maxR > p {
		p = min(p, sc.chunks[len(sc.chunks)-1].minR-1)
		sc.chunks = sc.chunks[:len(sc.chunks)-1]
	}
	if p <= sc.oldMaxR {
		return false
	}
	// Every event received at or before p was behind the skip (p < late
	// <= r) and none of the late ones is.
	sc.r, sc.id = p, math.MaxInt64
	return true
}

// extend applies a committed batch's skip extension.
func (sc *spaceScan) extend(b *sizeBatchOut) {
	if !b.extended {
		return
	}
	sc.valid, sc.r, sc.id = true, b.extR, b.extID
	if b.extProt == 0 {
		return
	}
	if len(sc.chunks) >= spaceKnownChunks {
		sc.chunks[1].n += sc.chunks[0].n
		sc.chunks[1].minR = sc.chunks[0].minR
		sc.chunks = append(sc.chunks[:0], sc.chunks[1:]...)
	}
	sc.chunks = append(sc.chunks, knownChunk{minR: b.extMinR, maxR: b.extMaxR, n: b.extProt})
}

// prepareScan validates or drops the skip (see spaceScan).
func (s *SQLite) prepareScan(ctx context.Context, now time.Time, sc *spaceScan) error {
	late, hasLate := s.marks.takeLate()
	var cnt, mx int64
	err := s.read(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM incidents),
 coalesce((SELECT seq FROM sqlite_sequence WHERE name='incidents'),0)`).Scan(&cnt, &mx)
	})
	if err != nil {
		return classify(err, "space incidents")
	}
	ns := now.UnixNano()
	keep := sc.valid &&
		cnt-sc.incCount == mx-sc.incSeq && // no incident deleted since the last check
		ns >= sc.started && ns-sc.started < int64(spaceSkipMaxAge)
	if keep && hasLate && late <= sc.r {
		keep = sc.rewind(late)
	}
	if !keep {
		sc.reset(ns)
	}
	sc.incCount, sc.incSeq = cnt, mx
	return nil
}

// sizeBatchOut is one sizeBatch's result.
type sizeBatchOut struct {
	scanned, deleted, protected int64
	lastR, lastID               int64 // keyset position reached
	more                        bool  // the batch stopped at a bound: more candidates may follow
	extending                   bool  // the skip may still extend from lastR, lastID
	extended                    bool  // the batch moved the skip to extR, extID
	extR, extID                 int64
	extProt, extMinR, extMaxR   int64 // evidence passed by the extension, and its oldest and newest receipt times
	keys                        []refKey
}

// sizeBatchSameSQL and sizeBatchLaterSQL read a batch's candidates in receipt order after the
// keyset position (curR, curID), with their evidence flags, in two index
// ranges that each start at the position: the rest of curR's receipt time
// (received=? AND id>?), then later receipt times (received>?). The OR
// form gathered and sorted every candidate after the position on each
// batch, and a row-value comparison seeks on received alone, so a burst
// of events sharing one receipt time was re-read on every batch.
const (
	sizeBatchSameSQL = `SELECT e.id, e.received,
 EXISTS(SELECT 1 FROM incident_events WHERE event_id=e.id) OR EXISTS(SELECT 1 FROM finding_events WHERE event_id=e.id)
 FROM events e WHERE e.received=? AND e.id>? AND e.received<? ORDER BY e.id LIMIT ?`
	sizeBatchLaterSQL = `SELECT e.id, e.received,
 EXISTS(SELECT 1 FROM incident_events WHERE event_id=e.id) OR EXISTS(SELECT 1 FROM finding_events WHERE event_id=e.id)
 FROM events e WHERE e.received>? AND e.received<? ORDER BY e.received, e.id LIMIT ?`
)

// sizeBatch examines up to spaceScanBatch events per retentionEventBatch
// of delMax received before cutoff after (curR, curID) in receipt order
// and deletes, in the same transaction, those that are not incident or
// finding evidence and have row id at most idCap (at most delMax). An event with a
// higher row id (committed within the recent floor) is held: kept, and the
// skip stops before it. One statement reads the candidates with their
// evidence flags from the receipt index and two index probes each; one
// statement deletes the chosen rows, re-checking the evidence links. The
// identities of deleted events received at or after keyFrom are returned
// in keys (pruned.go); size retention passes math.MinInt64.
func sizeBatch(ctx context.Context, tx *sql.Tx, cutoff, idCap, curR, curID int64, extending bool, keyFrom int64, delMax int) (out sizeBatchOut, err error) {
	// The batch's statements are bounded (scanMax rows read, delMax
	// deleted) and run with a context that is never cancelled: with the
	// run's cancellable one the driver started a goroutine per statement
	// to watch it (as ingest did before v14). Callers check their context
	// between batches, and writeThen checks it before the commit, so a
	// cancelled run still stops and rolls the batch back.
	ctx = context.WithoutCancel(ctx)
	out.lastR, out.lastID, out.extending = curR, curID, extending
	delMax = max(delMax, 1)
	// The scan reads up to spaceScanBatch events per retentionEventBatch
	// deletes, so a larger batch also reads proportionally further.
	scanMax := max(int64(delMax)*spaceScanBatch/retentionEventBatch, 1)
	var del []any
	var n int64
	full := false // the delete list reached retentionEventBatch
	scan := func(query string, args ...any) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return classify(err, "retention events")
		}
		defer rows.Close()
		for rows.Next() {
			var id, r int64
			var prot bool
			if err := rows.Scan(&id, &r, &prot); err != nil {
				return classify(err, "retention events")
			}
			n++
			out.lastR, out.lastID = r, id
			switch {
			case id > idCap:
				out.extending = false
			case prot:
				out.protected++
				if out.extending {
					if out.extProt == 0 {
						out.extMinR = r
					}
					out.extProt++
					out.extMaxR = r
				}
			default:
				del = append(del, id)
			}
			if out.extending {
				out.extended, out.extR, out.extID = true, r, id
			}
			if len(del) >= delMax {
				full = true
				return nil
			}
		}
		return classify(rows.Err(), "retention events")
	}
	if err := scan(sizeBatchSameSQL, curR, curID, cutoff, scanMax); err != nil {
		return sizeBatchOut{}, err
	}
	if !full && n < scanMax {
		if err := scan(sizeBatchLaterSQL, curR, cutoff, scanMax-n); err != nil {
			return sizeBatchOut{}, err
		}
	}
	out.more = full
	out.scanned = n
	if n >= scanMax {
		out.more = true
	}
	if len(del) == 0 {
		return out, nil
	}
	q := `DELETE FROM events WHERE id IN (` + strings.Repeat(",?", len(del))[1:] + `)
 AND NOT EXISTS(SELECT 1 FROM incident_events WHERE event_id=events.id)
 AND NOT EXISTS(SELECT 1 FROM finding_events WHERE event_id=events.id)
 RETURNING source, source_event_id, received`
	drows, err := tx.QueryContext(ctx, q, del...)
	if err != nil {
		return sizeBatchOut{}, classify(err, "retention delete event")
	}
	for drows.Next() {
		var src, sid string
		var r int64
		if err := drows.Scan(&src, &sid, &r); err != nil {
			drows.Close()
			return sizeBatchOut{}, classify(err, "retention delete event")
		}
		if r >= keyFrom {
			out.keys = append(out.keys, refKeyOf(src, sid))
		}
		out.deleted++
	}
	drows.Close()
	if err := drows.Err(); err != nil {
		return sizeBatchOut{}, classify(err, "retention delete event")
	}
	// Rows the delete kept became evidence between the two statements
	// (not possible inside one write transaction; counted, never assumed).
	out.protected += int64(len(del)) - out.deleted
	return out, nil
}

// planFloor measures the recent floor's volume and sets the run's
// effective floor (see FloorSharePct). Volume: events committed within
// spaceRecentFloor (commit marks) times the store's bytes per event (used
// bytes over the event count, counted at most every spaceCountEvery).
func (s *SQLite) planFloor(ctx context.Context, now time.Time, used int64, sharePct int, res *SpaceResult) error {
	res.FloorSharePct = sharePct
	res.FloorEvents = s.marks.committedSince(now.Add(-spaceRecentFloor))
	sc := &s.marks.scan
	ns := now.UnixNano()
	if !sc.countSeen || ns < sc.countAt || ns-sc.countAt >= int64(spaceCountEvery) {
		var n, f int64
		err := s.read(ctx, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM findings)`).Scan(&n, &f)
		})
		if err != nil {
			return classify(err, "space event count")
		}
		sc.count, sc.findCount, sc.countAt, sc.countSeen = n, f, ns, true
	}
	if n := s.eventsEstimate(); n > 0 {
		res.BytesPerEvent = used / n
	}
	if res.BytesPerEvent > 0 && res.FloorEvents > math.MaxInt64/res.BytesPerEvent {
		res.FloorBytes = math.MaxInt64
	} else {
		res.FloorBytes = res.FloorEvents * res.BytesPerEvent
	}
	budget := res.MaxBytes / 100 * int64(sharePct)
	if budget <= 0 || res.FloorBytes <= budget {
		return nil
	}
	res.FloorWarn = true
	f := time.Duration(float64(spaceRecentFloor) * (float64(budget) / float64(res.FloorBytes)))
	res.Floor = min(max(f, SpaceMinRecentFloor), spaceRecentFloor).Truncate(time.Second)
	return nil
}

// spaceCountEvery bounds how often a run counts the events (one walk of
// the smallest events index) for the bytes-per-event estimate.
const spaceCountEvery = 10 * time.Minute

// eventsEstimate is the events in the store now, between counts: the last
// count, less what size runs deleted since (they lower sc.count, which may
// go below 0), plus what committed since the count (commit marks; row ids
// are assigned in commit order). Guarded by spaceMu. Before v12 the
// committed events were left out of the bytes-per-event estimate and
// sc.count stopped at 0, so under steady ingest the estimate grew with
// every run (the global evidence bound's budget shrank with it) and a
// store whose runs had deleted more events than the count found read 0
// bytes per event, which turned the recent floor's shortening and the
// global evidence bound off until the next count.
func (s *SQLite) eventsEstimate() int64 {
	sc := &s.marks.scan
	if !sc.countSeen {
		return 0
	}
	return max(sc.count+s.marks.committedSince(time.Unix(0, sc.countAt)), 0)
}

// auditFloor appends one "retention.size.floor" row when the recent floor
// does not fit its share of the cap, at most once per spaceAuditEvery.
func (s *SQLite) auditFloor(res *SpaceResult) {
	if !res.FloorWarn {
		return
	}
	now := s.now()
	s.msMu.Lock()
	last := s.spaceAudited[spaceFloorAuditKey]
	quiet := !last.IsZero() && now.Sub(last) < spaceAuditEvery && !now.Before(last)
	if !quiet {
		s.spaceAudited[spaceFloorAuditKey] = now
	}
	s.msMu.Unlock()
	if quiet {
		return
	}
	detail := fmt.Sprintf("floor_bytes=%d share_pct=%d max=%d floor_events=%d per_event=%d floor=%ds min_floor=%ds",
		res.FloorBytes, res.FloorSharePct, res.MaxBytes, res.FloorEvents, res.BytesPerEvent,
		int64(res.Floor/time.Second), int64(SpaceMinRecentFloor/time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = s.Audit(ctx, AuditEntry{At: now, Actor: "system", Action: "retention.size.floor", Detail: detail})
}

func (s *SQLite) recordSpace(pol SizePolicy, invalid bool, res *SpaceResult, z sizes) {
	wal := s.walBytes()
	s.msMu.Lock()
	defer s.msMu.Unlock()
	m := &s.ms
	m.SizeMode, m.SizeHighPct, m.SizeLowPct, m.SizePolicyInvalid = pol.Mode, pol.HighPct, pol.LowPct, invalid
	m.SpaceUsedBytes, m.SpaceMaxBytes = res.BytesAfter, res.MaxBytes
	m.SpaceFileBytes, m.SpaceWALBytes = z.file, wal
	m.SpaceSizesAt = s.now()
	if res.Outcome == SpaceBelowHigh || res.Outcome == "" {
		m.SpaceProtectedOnly, m.SpaceRecentOnly, m.SpaceForcedNoRoom = false, false, false
		return
	}
	m.SpaceRuns++
	m.SpaceLastRun = s.now()
	if res.FloorSharePct > 0 { // the floor was measured
		m.SpaceFloor, m.SpaceFloorWarn, m.SpaceFloorBytes = res.Floor, res.FloorWarn, res.FloorBytes
		m.SpaceFloorEvents, m.SpaceBytesPerEvent, m.SpaceFloorSharePct = res.FloorEvents, res.BytesPerEvent, res.FloorSharePct
	}
	m.SpaceProtectedOld, m.SpaceProtectedRecent = res.ProtectedOld, res.ProtectedRecent
	if res.EvidenceSharePct > 0 { // the bound was evaluated
		m.SpaceEvidenceLinks, m.SpaceEvidenceBudget, m.SpaceEvidenceSharePct = res.EvidenceLinks, res.EvidenceBudget, res.EvidenceSharePct
		m.SpaceEvidenceBound = res.EvidenceBound
	}
	if res.EvidenceReleased > 0 {
		m.SpaceEvidenceReleased += uint64(res.EvidenceReleased)
	}
	m.SpaceLastOutcome = res.Outcome
	m.SpaceLastDeleted = res.EventsDeleted
	m.SpaceLastReleased, m.SpaceLastEvidencePhase = res.EvidenceReleased, res.EvidencePhase
	m.SpaceLastForced, m.SpaceLastFreedBytes = res.Forced, res.FreedBytes
	m.SpaceLastEarly = res.Early
	if res.EventsDeleted > 0 {
		m.SpaceEventsDeleted += uint64(res.EventsDeleted)
	}
	m.SpaceProtectedOnly = res.Outcome == SpaceProtectedOnly
	m.SpaceRecentOnly = res.Outcome == SpaceRecentOnly
	m.SpaceForcedNoRoom = res.Outcome == SpaceForcedNoRoom
}

// spaceReleaseAuditEvery bounds audit rows for runs that released
// evidence but deleted no event: at most one per interval; the links
// released by the runs in between are added to the next row's released
// count, so no release goes unaudited.
const spaceReleaseAuditEvery = time.Minute

// spaceReleaseAuditKey rate-limits release-only rows in spaceAudited (not
// an outcome).
const spaceReleaseAuditKey SpaceOutcome = "evidence_release"

// auditSpace appends one audit row for a run that acted. Runs that delete
// events are always audited; runs that only released evidence at most once
// per spaceReleaseAuditEvery (the released count carries over); runs that
// did neither at most once per spaceAuditEvery per outcome. The row is
// written with its own short deadline so a cancelled run is still
// recorded.
//
// Detail fields (fixed vocabulary, counts only): mode, result, deleted,
// recent (tier 2 deletes), protected, prot_old, prot_recent, floor,
// before, after, high, low, freed (bytes the run's own deletes freed),
// released (evidence links released by the global bound, including runs
// not audited since the last row), bound (1 when the links were over the
// budget), forced (1 when a refused batch forced the run), phase (the
// deepest phase of the bound entered, EvidencePhaseNone..EvidencePhaseWhole)
// and early (1 when the measured growth started the run below the high
// watermark).
// When the detail would exceed the audit bound, the least important fields
// are left out (spaceAuditDetail).
func (s *SQLite) auditSpace(res *SpaceResult) {
	now := s.now()
	quiet := func(key SpaceOutcome, every time.Duration) bool {
		last := s.spaceAudited[key]
		q := !last.IsZero() && now.Sub(last) < every && !now.Before(last)
		if !q {
			s.spaceAudited[key] = now
		}
		return q
	}
	s.msMu.Lock()
	var skip bool
	switch {
	case res.EventsDeleted > 0:
	case res.EvidenceReleased > 0:
		skip = quiet(spaceReleaseAuditKey, spaceReleaseAuditEvery)
	default:
		skip = quiet(res.Outcome, spaceAuditEvery)
	}
	s.msMu.Unlock()
	s.auditSpaceRow(now, res, skip) // spacepending.go: the carried-over count is persisted
}

// spaceAuditDetail builds the retention.size detail (see auditSpace). Audit
// details are bounded (maxAuditDetail): when the full form is longer, the
// fields are dropped least important first until it fits; mode, result,
// deleted, released, after, high, forced, bound, phase and prot_recent
// always fit.
func spaceAuditDetail(res *SpaceResult, released int64) string {
	b := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	type kv struct {
		k, v string
		drop int // 0: always kept; higher drops first
	}
	i64 := func(n int64) string { return strconv.FormatInt(n, 10) }
	f := []kv{
		{"mode", string(res.Mode), 0}, {"result", string(res.Outcome), 0},
		{"deleted", i64(res.EventsDeleted), 0}, {"recent", i64(res.RecentDeleted), 7},
		{"protected", i64(res.Protected), 2}, {"prot_old", i64(res.ProtectedOld), 8},
		{"prot_recent", i64(res.ProtectedRecent), 0}, {"floor", i64(int64(res.Floor/time.Second)) + "s", 3},
		{"before", i64(res.BytesBefore), 6}, {"after", i64(res.BytesAfter), 0},
		{"high", i64(res.HighBytes), 0}, {"low", i64(res.LowBytes), 5},
		{"freed", i64(res.FreedBytes), 4}, {"released", i64(released), 0},
		{"bound", b(res.EvidenceBound), 0}, {"forced", b(res.Forced), 0},
		{"phase", strconv.Itoa(res.EvidencePhase), 0}, {"early", b(res.Early), 1},
	}
	join := func(level int) string {
		var sb strings.Builder
		for _, x := range f {
			if x.drop != 0 && x.drop >= level {
				continue
			}
			if sb.Len() > 0 {
				sb.WriteByte(' ')
			}
			sb.WriteString(x.k + "=" + x.v)
		}
		return sb.String()
	}
	d := join(math.MaxInt)
	for level := 8; len(d) > maxAuditDetail && level > 0; level-- {
		d = join(level)
	}
	return d
}
