// Package engine is Security Goblin's processing loop: it accepts parse
// records from intake, runs each source's parser chain, feeds accepted events
// to the detection rules, and writes events, findings and per-source counters
// to the store in batches.
//
// Design:
//
//   - Offer (the intake.Sink) never blocks. It enqueues into a bounded
//     channel and returns false when the queue is full (Config.QueueSize
//     records or Config.QueueBytes of queued record memory), the engine is
//     not running, or storage is full. The caller counts the drop through
//     Counter (intake.CountDropped), which keeps the gap visible.
//   - One owner goroutine parses records, runs every rule (rules are not
//     thread-safe), and builds batches of up to Config.BatchMax events or
//     Config.BatchWait, whichever comes first. While the writer is still
//     committing the previous batch, the owner keeps parsing and lets the
//     next batch grow up to Config.BatchMaxBusy events instead of waiting,
//     and hands it over as soon as the writer is idle: under load, fewer
//     and larger commits amortize the per-commit fsync. A batch is also
//     handed over once its events hold Config.BatchMaxBytes (raw lines
//     with RetainRaw), so at most three batches (committing, handed over,
//     building) plus the queue's byte budget bound the engine's memory.
//   - One writer goroutine applies batches with store.ApplyBatch. While it
//     retries, the owner blocks on the hand-off, the queue fills, and Offer
//     starts returning false: backpressure is visible, never silent.
//
// Failure handling:
//
//   - store.ErrFull: intake is refused (Offer returns false), the state is
//     "full", and the same batch is retried every Config.RetryEvery until it
//     commits or Stop's deadline passes. With a store that supports
//     size-based retention (store.SQLite.ReclaimSpace) a run starts at once
//     and the batch is retried as soon as it freed space; the store deletes
//     the oldest events that are not incident evidence, never evidence
//     (protected evidence is bounded per incident: store.EvidencePolicy). The
//     batch's counter deltas, and the intake counts gathered meanwhile, are
//     committed on their own (the store accepts counter-only batches at the
//     quota), so drop counts stay durable while full; batches the owner
//     hands over while full carry no counters (they go to the same
//     counter-only path instead of waiting behind the full retry); at Stop
//     a last counter-only commit is attempted for whatever is still pending.
//     Detections are not held behind the refused events either: findings
//     that cite no event of the refused batch (their evidence is already
//     stored, or they have none, like source.silent) are committed
//     findings-only, which the store accepts within its findings reserve.
//     While it retries, the writer also takes batches the owner hands over
//     (holding records that were queued before storage filled: Offer
//     refuses meanwhile), commits their findings the same way, and commits
//     what is left of them in order after the current batch. Held batches
//     are bounded by memory (heldBudget: twice Config.QueueBytes plus one
//     batch, which covers everything that was queued when storage filled)
//     and by count (maxHeld), not by a small count, so the owner keeps
//     parsing the queued records and running rule Ticks while full, and
//     source.silent and other detections keep committing (v7 DN-03). A
//     finding citing an event not yet committed (in the current batch or
//     any held one) stays with its batch, so events still precede the
//     findings derived from them; it never sinks the evidence-free and
//     already-evidenced findings it was handed over with.
//   - Rule panics and invalid rule findings are counted (RulePanics,
//     InvalidFindings); each rule's first panic is logged with the rule id
//     only (parser panics with the source id), later ones at most once per
//     ruleLogEvery. While they keep rising an otherwise ok state reads
//     "degraded" with ReasonRuleFailure (hysteresis as for backpressure).
//   - Overload: when the queue is near full (records or bytes) or intake
//     dropped records, an otherwise ok state reads "degraded" with
//     ReasonBackpressure (with hysteresis); Status.IntakeDropped counts
//     drops live. When a rule drops events at its capacity, an otherwise ok
//     state reads "degraded" with ReasonRuleCapacity (same hysteresis);
//     Status.RuleDropped sums the rules' drops.
//   - Host clock stepped back (a tick more than ClockStepTolerance behind
//     the newest tick time used): counted in Status.ClockSteps, the state
//     reads "degraded" with ReasonClockStep, and rule state is not
//     persisted until ticks have advanced normally for ClockSettle.
//   - store.ErrUncertain: the state is "degraded". The identical batch is
//     retried; the store contract makes that idempotent (same event id and
//     content is a duplicate, an already-recorded finding is not duplicated),
//     so findings are never re-derived or re-emitted with new content. The
//     batch's counter deltas are dropped before the retry, because counters
//     are not idempotent; Status.CountersDiscarded records how many.
//   - Items are checked with the store's own rules (store.CheckEvent,
//     store.CheckFinding) before they join a batch, so one bad item is
//     refused alone and counted (InvalidEvents, InvalidFindings) instead of
//     sinking the batch. Records whose trusted receipt time is outside the
//     store's range (a host clock before 1971 or far in the future) are
//     refused and counted in Status.ClockRejected, and the state reads
//     "degraded" with ReasonClock until the clock is back in range.
//   - store.ErrInvalid or store.ErrConflict for a whole batch (a mismatch
//     the checks above did not catch): the batch is retried once item by
//     item, by bisection: events first, then findings, then counters. Only
//     the items the store refuses on their own are dropped, counted in
//     Status.QuarantinedEvents / QuarantinedFindings (counters in
//     CountersDiscarded). A refused event's reference is remembered (bounded)
//     and removed from later findings that cite it (Status.LostEvidenceRefs);
//     a finding left with no evidence is quarantined, so one lost event
//     cannot cascade into later batches.
//   - Batches never exceed the store's limits: New refuses a BatchMax above
//     store.MaxBatchFindings, and findings (also those of one Tick) are
//     flushed in chunks of BatchMax.
//   - Any other error (including store.ErrCorrupt): "degraded", retried with
//     backoff until it commits or Stop's deadline passes.
//
// Restart: Start replays store.RecentEvents for the last detect.MaxWindow
// through the rules with emission suppressed. Because events and the
// findings derived from them commit in one transaction, a replayed event's
// findings were already stored, so suppression does not lose findings and
// does not duplicate them. Findings produced by Tick (rate-limited
// summaries) may be produced again after a restart, sometimes with only part
// of the evidence of the summary recorded before (when the warm-up window
// starts inside it); the store does not record a finding whose every
// evidence event is already evidence of the same rule and group, so such a
// re-report is a no-op. source.silent episodes are restored from open
// incidents.
//
// What is NOT guaranteed: an event that was accepted by Offer but not yet
// committed is lost if the process dies; records whose source was removed
// while queued are counted and discarded; the engine does not judge whether
// a source's clock is right (detection windows use the trusted receipt
// time); rule state beyond MaxWindow (the privileged-address baseline) is
// only kept across restarts with Config.PersistState (saved in chunks of
// store settings, see persistState).
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/detect/rules"
	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/intake"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Defaults.
const (
	DefaultQueueSize   = 65536
	DefaultBatchMax    = 500
	DefaultBatchWait   = 250 * time.Millisecond
	DefaultTickEvery   = 30 * time.Second
	DefaultRetryEvery  = 5 * time.Second
	DefaultStateEvery  = 10 * time.Minute
	DefaultWarmupLimit = 1_000_000
	// DefaultWarmupBudget bounds the wall time of the warm-up replay.
	DefaultWarmupBudget = 10 * time.Second
	// DefaultSpaceEvery is how often size-based retention is checked when
	// the store supports it (one cheap read when below the watermark).
	DefaultSpaceEvery = time.Minute
	MaxRetryBackoff   = time.Minute
	spaceTimeout      = 10 * time.Minute
	// finalCounterTimeout bounds the last counter-only commit at Stop.
	finalCounterTimeout = 2 * time.Second
	// stateSaveTimeout bounds one rule-state save at Stop (a maximum-size
	// baseline is about 1,250 settings).
	stateSaveTimeout = time.Minute
	commitTimeout    = 30 * time.Second
	queryTimeout     = 10 * time.Second
	warmupPage       = 10_000
	maxRestoreOpen   = 4096
	// StateSettingPrefix + rule id is the settings key for persisted rule
	// state (a manifest naming its chunks; see persistState).
	StateSettingPrefix = "engine.rule_state."
	// MaxStateChunks bounds one rule's persisted state: chunks of
	// StateChunkBytes raw bytes, each stored base64 in one setting. It
	// covers rules.MaxBaselineJSON.
	MaxStateChunks  = 1366
	StateChunkBytes = store.MaxSettingBytes / 4 * 3
	MaxStateBytes   = MaxStateChunks * StateChunkBytes
	// maxLostRefs bounds the remembered references of events the store
	// refused (oldest forgotten first).
	maxLostRefs = 65536
	// maxHeld bounds the number of batches the writer takes off the
	// hand-off while storage is full (see pullWhileFull); heldBudget bounds
	// their memory.
	maxHeld = 4096
	// findingCost is the memory charged to a held finding (struct and
	// strings), plus refCost per evidence reference.
	findingCost = 512
	refCost     = 96
	// ruleLogEvery rate-limits panic log lines per rule (and per parser
	// source) after the first.
	ruleLogEvery = time.Minute
	// maxPanicLogKeys bounds the panic log limiter's keys.
	maxPanicLogKeys = 4096
	stateManifest   = "sg-chunks-v1"
)

// DefaultBatchMaxBusy is the event cap of a batch built while the writer is
// busy (see Config.BatchMaxBusy).
const DefaultBatchMaxBusy = 5000

// Memory bounds.
const (
	// DefaultQueueBytes bounds the memory charged to queued records (see
	// Config.QueueBytes): 64 MiB.
	DefaultQueueBytes = 64 << 20
	// MinQueueBytes is the smallest accepted Config.QueueBytes: room for a
	// few maximum-size frames.
	MinQueueBytes = 1 << 20
	// DefaultBatchMaxBytes bounds the memory charged to one batch's events
	// (see Config.BatchMaxBytes): 8 MiB.
	DefaultBatchMaxBytes = 8 << 20
	// MinBatchMaxBytes is the smallest accepted Config.BatchMaxBytes.
	MinBatchMaxBytes = 64 << 10
	// recordOverhead and eventOverhead are the fixed charges per queued
	// record and per batched event (struct, slice and string headers).
	recordOverhead = 256
	eventOverhead  = 512
)

// Host clock steps.
const (
	// ClockStepTolerance: a tick more than this far behind the newest tick
	// time used is a backward step of the host clock.
	ClockStepTolerance = 10 * time.Minute
	// ClockSettle: after a step, the clock is trusted again once ticks have
	// advanced normally (no further step) for this long.
	ClockSettle = 10 * time.Minute
)

var (
	ErrConfig  = errors.New("engine: invalid configuration")
	ErrState   = errors.New("engine: not in a state that allows this call")
	ErrStopped = errors.New("engine: stop deadline passed before the queue was flushed")
)

// Config configures an Engine. Store and Parsers are required.
type Config struct {
	Store   store.Store
	Parsers *parse.Registry
	// Rules defaults to rules.Default(rules.Options{PrivilegedNames,
	// AddrBurstThreshold}).
	Rules           []detect.Rule
	PrivilegedNames []string
	// AddrBurstThreshold is the auth.addr_failure_burst threshold: 0 means
	// rules.AddrBurstDefaultThreshold (20); otherwise 5..100, and a value
	// outside that range is ErrConfig.
	AddrBurstThreshold int

	QueueSize int // default DefaultQueueSize
	// QueueBytes bounds the memory charged to queued records: Line, Body
	// and header strings plus a fixed per-record overhead (a Body that
	// shares Line's memory is charged twice: the bound errs high). Offer
	// refuses a record that would exceed it, counted as a drop like a full
	// queue. Default DefaultQueueBytes; at least MinQueueBytes.
	QueueBytes int64
	// BatchMaxBytes hands a batch to the writer (blocking, as at
	// BatchMaxBusy) once its events are charged this much memory: raw
	// lines (RetainRaw), text fields and attributes plus a fixed per-event
	// overhead. Default DefaultBatchMaxBytes; at least MinBatchMaxBytes.
	BatchMaxBytes int
	BatchMax      int           // events (or findings) per batch; default DefaultBatchMax; at most store.MaxBatchFindings
	BatchWait     time.Duration // max time an event waits for its batch; default DefaultBatchWait
	TickEvery     time.Duration // rule Tick interval; default DefaultTickEvery
	RetryEvery    time.Duration // storage retry base interval; default DefaultRetryEvery

	// BatchMaxBusy caps the events of a batch that keeps growing while the
	// writer is still committing the previous one; default
	// max(BatchMax, DefaultBatchMaxBusy); at most store.MaxBatchEvents.
	// Findings still flush at BatchMax.
	BatchMaxBusy int

	// RetainRaw copies Record.Line into Event.Raw (truncated to
	// event.MaxRawLen). Off by default: raw lines may contain secrets that
	// sources log by mistake. When off, any Raw a parser set is cleared.
	// It is the value at Start; SetRetainRaw changes it while running.
	RetainRaw bool

	// PersistState saves the state of rules that support it (the privileged
	// address baseline) in store settings every StateEvery and at Stop, and
	// restores it at Start before warm-up.
	PersistState bool
	StateEvery   time.Duration // default DefaultStateEvery

	WarmupLimit int // max events replayed at Start; default DefaultWarmupLimit
	// WarmupBudget bounds the replay's wall time; default
	// DefaultWarmupBudget. When the store can seek (store.SQLite) the
	// replay starts at the newest WarmupLimit events of the window and,
	// if the measured rate would overrun the budget, skips forward so
	// the newest events are the ones replayed; what is skipped is
	// reported in Status.WarmupTruncated.
	WarmupBudget time.Duration
	// SpaceEvery is the size-based retention check interval (store
	// support required); default DefaultSpaceEvery. A commit refused with
	// store.ErrFull also starts a check at once.
	SpaceEvery time.Duration

	Logger *slog.Logger // default: discard
	// Now is the trusted clock; default time.Now. The engine strips its
	// monotonic reading (Round(0)): tick and receipt times are wall-clock
	// times, so a backward step of the host clock is seen (checkClockStep)
	// and stamped times compare as stored.
	Now func() time.Time
}

// StatefulRule is implemented by rules whose state outlives detect.MaxWindow
// (rules.NewSourcePrivileged). Import must treat its input as untrusted.
type StatefulRule interface {
	Export() ([]byte, error)
	Import([]byte) error
}

// timedImporter is implemented by stateful rules that judge restored times
// against a given clock (rules.NewSourcePrivileged.ImportAt): restoreState
// passes the engine's trusted clock, not the wall clock.
type timedImporter interface {
	ImportAt([]byte, time.Time) error
}

// spaceKeeper is implemented by stores with size-based retention and
// maintenance status (store.SQLite).
type spaceKeeper interface {
	ReclaimSpace(ctx context.Context) (store.SpaceResult, error)
	MaintStatus() store.MaintStatus
}

// spaceWaker is implemented by stores whose commits signal that the used
// size reached the high watermark between checks (store.SQLite.SpaceWake):
// the space loop starts a check on it (v20 backstop).
type spaceWaker interface {
	SpaceWake() <-chan struct{}
}

// settingsBatcher is implemented by stores that write many settings in one
// transaction (store.SQLite).
type settingsBatcher interface {
	PutSettings(ctx context.Context, kvs []store.SettingKV) error
}

// warmupSeeker is implemented by stores that can find where the newest n
// events of a window begin (store.SQLite).
type warmupSeeker interface {
	WarmupSince(ctx context.Context, since time.Time, n int) (time.Time, error)
}

// openRestorer is implemented by rules whose group key is the source id and
// that must not repeat an episode already open as an incident
// (rules.SourceSilent).
type openRestorer interface {
	RestoreOpen(groupKeys []string)
}

type chainTable struct {
	bySource map[string][]parse.Parser
}

type tickMsg struct {
	now     time.Time
	views   []detect.SourceView
	viewsOK bool
}

type pending struct {
	b       store.Batch
	created time.Time
	cost    int64 // memory charged while held (writer only)
}

// Engine is the processing loop. Create with New, then Start, Offer, Stop.
type Engine struct {
	cfg   Config
	st    store.Store
	log   *slog.Logger
	now   func() time.Time
	rules []detect.Rule

	queue chan parse.Record
	// queueBytes is the memory charged to records in queue (recordCost):
	// Offer adds before enqueueing, the owner subtracts on receive.
	queueBytes   atomic.Int64
	refusedBytes atomic.Uint64 // Offer refusals because QueueBytes was reached
	gate         sync.RWMutex  // Offer holds it shared while enqueueing; Stop takes it to close intake
	open         bool          // guarded by gate
	full         atomic.Bool
	chains       atomic.Pointer[chainTable]
	counters     *intakeCounters

	tickCh   chan tickMsg
	writeCh  chan *pending
	idle     chan struct{} // the writer signals after each commit (buffered 1)
	stopCh   chan struct{}
	abort    chan struct{} // closed when Stop's deadline passes
	rootCtx  context.Context
	cancel   context.CancelFunc
	ownerWG  sync.WaitGroup
	writerWG sync.WaitGroup
	tickerWG sync.WaitGroup
	stopOnce sync.Once
	abortOne sync.Once

	// Owner-goroutine state.
	batch       *pending
	parseCtr    map[string]*store.SourceCounter // deltas for the next batch
	totals      map[string]*store.SourceCounter // cumulative since start, for Status
	lastPersist time.Time
	o           ownerCounters
	batchBytes  int // memory charged to the building batch's events (eventCost)

	// Host clock steps (owner goroutine, atomics read by Status).
	maxTick      time.Time // newest tick time used
	stepAt       time.Time // tick time of the last backward step
	clockSteps   atomic.Uint64
	clockStepped atomic.Bool

	wantFlush bool // the batch is due but the writer was busy; hand it over on idle

	mu        sync.Mutex
	lifecycle int // 0 new, 1 running, 2 stopped
	s         Status
	committed atomic.Uint64 // events committed, for the rate sampler

	// retainRaw is Config.RetainRaw, changed live by SetRetainRaw; the
	// owner reads it for every record it parses.
	retainRaw atomic.Bool

	// Counters shared by the owner and writer goroutines.
	lost                *refSet // events the store refused, for evidence stripping
	clockBad            atomic.Bool
	clockRejected       atomic.Uint64
	quarantinedEvents   atomic.Uint64
	quarantinedFindings atomic.Uint64
	lostEvidenceRefs    atomic.Uint64
	rejectedBatches     atomic.Uint64
	rejectedCounters    atomic.Uint64 // counter increments refused by the store alone
	prunedCounters      atomic.Uint64 // intake counts discarded when a source was removed
	lostCounters        atomic.Uint64 // counter increments never committed (Stop while storage failed)
	// stopFull is set when Stop found storage full (errStopFull): every
	// event lost from then on is counted in lostStopFull as well.
	stopFull     atomic.Bool
	lostStopFull atomic.Uint64
	// lostStopFullFindings counts the findings lost the same way.
	lostStopFullFindings atomic.Uint64
	refusedFull          atomic.Uint64 // Offer refusals because storage was full
	countersWhileFull    atomic.Uint64 // counter increments committed counter-only while storage was full
	findingsWhileFull    atomic.Uint64 // findings committed findings-only while storage was full

	// Writer goroutine only: batches the writer took off writeCh while
	// retrying a full commit, to commit their findings early (see
	// pullWhileFull); they are committed, in order, after the current one.
	held        []*pending
	heldBytes   int64                      // sum of held batches' cost
	heldRefs    map[detect.EventRef]uint32 // events of held batches (not yet committed)
	writeClosed bool

	// Counter deltas waiting for a counter-only commit (storage full, or
	// Stop's deadline passed with a batch pending). Guarded by pmu; at most
	// one entry per known source. wtotals mirrors e.totals for counts the
	// writer folded from intake (guarded by mu).
	pmu        sync.Mutex
	pendingCtr map[string]*store.SourceCounter
	wtotals    map[string]*store.SourceCounter

	// Size-based retention (spaceKeeper stores only).
	space       spaceKeeper
	spaceKick   chan struct{} // buffered 1: run a check now
	spaceFreed  chan struct{} // buffered 1: a check deleted events; retry a full commit now
	spaceCancel context.CancelFunc
	spaceWG     sync.WaitGroup

	// Backpressure sampler (ticker goroutine; tests call sampleBackpressure).
	bpMu sync.Mutex
	bp   bpState
	rp   bpState // rule-capacity hysteresis (same sampler)
	rf   bpState // rule-failure hysteresis (same sampler)
	// ruleDropped is the sum of the rules' Dropped plus EvictedActive
	// (state lost at capacity), published by the owner for the
	// rule-capacity sampler.
	ruleDropped atomic.Uint64
	// ruleFailures counts rule panics plus invalid rule findings, live
	// (the rule-failure sampler reads it).
	ruleFailures atomic.Uint64
	// panicLog rate-limits panic log lines per rule id or parser source
	// (owner goroutine, and Start before it runs).
	panicLog    map[string]*panicLogState
	sampleEvery time.Duration
	elapsed     func() time.Time // monotonic wall clock for the warm-up budget
	warmupPage  int              // RecentEvents page size (tests shrink it)

	// Persisted rule state (owner goroutine, and Start before it runs).
	// retryLog rate-limits the commit retry warning (logRetry; writer
	// goroutine only).
	retryLog struct {
		class   string
		at      time.Time
		skipped uint64
	}
	// deferredState holds persisted rule state read at Start while the
	// host clock was outside the trusted range (restoreState): it is
	// imported at the first trusted tick or record, and the rule's state
	// is not saved meanwhile (owner goroutine only after Start).
	deferredState map[string]deferredRuleState
	stateGen      map[string]byte     // generation ('a' or 'b') of the saved chunks
	stateSaved    map[string][32]byte // hash of the last state saved or restored
}

type ownerCounters struct {
	unknownSource, invalidRecords, invalidEvents, invalidFindings uint64
	parserPanics, rulePanics, suppressed, countersDiscarded       uint64
	ticks                                                         uint64
	stateSaveFailures, stateTooLarge, stateSavesSkipped           uint64
}

// New validates cfg and builds an engine. It does not touch the store.
func New(cfg Config) (*Engine, error) {
	if cfg.Store == nil || cfg.Parsers == nil || cfg.QueueSize < 0 || cfg.BatchMax < 0 ||
		cfg.BatchMaxBusy < 0 || cfg.BatchMaxBusy > store.MaxBatchEvents ||
		cfg.BatchMax > store.MaxBatchFindings || cfg.BatchMax > store.MaxBatchEvents ||
		cfg.BatchWait < 0 || cfg.TickEvery < 0 || cfg.RetryEvery < 0 || cfg.StateEvery < 0 || cfg.WarmupLimit < 0 ||
		cfg.WarmupBudget < 0 || cfg.SpaceEvery < 0 ||
		cfg.QueueBytes < 0 || (cfg.QueueBytes > 0 && cfg.QueueBytes < MinQueueBytes) ||
		cfg.BatchMaxBytes < 0 || (cfg.BatchMaxBytes > 0 && cfg.BatchMaxBytes < MinBatchMaxBytes) {
		return nil, ErrConfig
	}
	def := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	defD := func(v *time.Duration, d time.Duration) {
		if *v == 0 {
			*v = d
		}
	}
	def(&cfg.QueueSize, DefaultQueueSize)
	def(&cfg.BatchMaxBytes, DefaultBatchMaxBytes)
	if cfg.QueueBytes == 0 {
		cfg.QueueBytes = DefaultQueueBytes
	}
	def(&cfg.BatchMax, DefaultBatchMax)
	def(&cfg.BatchMaxBusy, max(cfg.BatchMax, DefaultBatchMaxBusy))
	cfg.BatchMaxBusy = max(cfg.BatchMaxBusy, cfg.BatchMax)
	def(&cfg.WarmupLimit, DefaultWarmupLimit)
	defD(&cfg.BatchWait, DefaultBatchWait)
	defD(&cfg.TickEvery, DefaultTickEvery)
	defD(&cfg.RetryEvery, DefaultRetryEvery)
	defD(&cfg.StateEvery, DefaultStateEvery)
	defD(&cfg.WarmupBudget, DefaultWarmupBudget)
	defD(&cfg.SpaceEvery, DefaultSpaceEvery)
	ro := rules.Options{PrivilegedNames: cfg.PrivilegedNames, AddrBurstThreshold: cfg.AddrBurstThreshold}
	if rules.ValidateOptions(ro) != nil {
		return nil, ErrConfig
	}
	if cfg.Rules == nil {
		cfg.Rules = rules.Default(ro)
	}
	seen := map[string]bool{}
	for _, r := range cfg.Rules {
		if r == nil || !event.ValidID(r.ID()) || seen[r.ID()] {
			return nil, ErrConfig
		}
		seen[r.ID()] = true
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	clock := cfg.Now
	e := &Engine{
		cfg: cfg, st: cfg.Store, log: cfg.Logger, now: func() time.Time { return clock().Round(0) }, rules: cfg.Rules,
		queue:    make(chan parse.Record, cfg.QueueSize),
		counters: newIntakeCounters(),
		tickCh:   make(chan tickMsg, 1),
		writeCh:  make(chan *pending, 1),
		idle:     make(chan struct{}, 1),
		stopCh:   make(chan struct{}),
		abort:    make(chan struct{}),
		parseCtr: make(map[string]*store.SourceCounter),
		totals:   make(map[string]*store.SourceCounter),
		lost:     newRefSet(maxLostRefs),
		stateGen: make(map[string]byte), stateSaved: make(map[string][32]byte),
		deferredState: make(map[string]deferredRuleState),
		pendingCtr:    make(map[string]*store.SourceCounter),
		wtotals:       make(map[string]*store.SourceCounter),
		spaceKick:     make(chan struct{}, 1),
		spaceFreed:    make(chan struct{}, 1),
		sampleEvery:   time.Second,
		elapsed:       time.Now,
		warmupPage:    warmupPage,
	}
	e.space, _ = cfg.Store.(spaceKeeper)
	e.retainRaw.Store(cfg.RetainRaw)
	e.rootCtx, e.cancel = context.WithCancel(context.Background())
	e.batch = &pending{}
	e.chains.Store(&chainTable{bySource: map[string][]parse.Parser{}})
	e.s.State = StateStarting
	return e, nil
}

// Counter returns the intake.Counter that listeners must use; its counts are
// folded into per-source store counters with every batch.
func (e *Engine) Counter() intake.Counter { return e.counters }

// SetRetainRaw changes raw-line retention (Config.RetainRaw) while the
// engine runs: records parsed from now on (the batch being built and every
// later one) keep their raw line when on, and none when off. Events already
// stored are not changed. Safe for concurrent use.
func (e *Engine) SetRetainRaw(on bool) { e.retainRaw.Store(on) }

// RetainRaw reports whether the engine keeps raw lines for the records it
// parses now: the value in force, which the settings page shows.
func (e *Engine) RetainRaw() bool { return e.retainRaw.Load() }

// Offer enqueues a record without blocking. It returns false when the queue
// is full, the engine is not running, or storage is full; the caller then
// counts intake.CountDropped for the source. On true the engine owns
// rec.Body and rec.Line: the caller must not modify them afterwards.
func (e *Engine) Offer(rec parse.Record) bool {
	e.gate.RLock()
	defer e.gate.RUnlock()
	if !e.open {
		return false
	}
	if e.full.Load() {
		e.refusedFull.Add(1)
		return false
	}
	cost := recordCost(&rec)
	if e.queueBytes.Add(cost) > e.cfg.QueueBytes {
		e.queueBytes.Add(-cost)
		e.refusedBytes.Add(1)
		return false
	}
	select {
	case e.queue <- rec:
		return true
	default:
		e.queueBytes.Add(-cost)
		return false
	}
}

// recordCost is the memory charged to a queued record (see
// Config.QueueBytes).
func recordCost(rec *parse.Record) int64 {
	return int64(len(rec.Line)+len(rec.Body)+len(rec.Source)+len(rec.Host)+len(rec.App)+len(rec.PID)) + recordOverhead
}

// eventCost is the memory charged to a batched event (see
// Config.BatchMaxBytes).
func eventCost(ev *event.Event) int {
	n := eventOverhead + len(ev.Raw) + len(ev.Source) + len(ev.SourceEventID) + len(ev.Host) + len(ev.App) +
		len(ev.Subject) + len(ev.Protocol) + len(ev.Parser) + len(ev.Kind)
	for i := range ev.Attrs {
		n += 32 + len(ev.Attrs[i].Key) + len(ev.Attrs[i].Value)
	}
	return n
}

// dequeue releases a record's charge when the owner takes it off the queue.
func (e *Engine) dequeue(rec *parse.Record) { e.queueBytes.Add(-recordCost(rec)) }

var _ intake.Sink = (*Engine)(nil)

// Start loads sources, restores persisted rule state, replays the last
// detect.MaxWindow of events through the rules with emission suppressed,
// and starts the goroutines. ctx bounds only this startup work; the engine
// runs until Stop. A store error during startup is returned and the engine
// is not started; an Engine is single-use, so create a new one to retry.
func (e *Engine) Start(ctx context.Context) error {
	e.mu.Lock()
	if e.lifecycle != 0 {
		e.mu.Unlock()
		return ErrState
	}
	e.lifecycle = 1
	e.mu.Unlock()

	srcs, err := e.st.ListSources(ctx)
	if err != nil {
		return e.failStart(err)
	}
	e.chains.Store(e.buildChains(srcs))
	if views, err := e.sourceViews(ctx, srcs); err == nil {
		e.setViews(views)
	} else {
		return e.failStart(err)
	}
	if e.cfg.PersistState {
		e.restoreState(ctx)
	}
	if store.TrustedTimeOK(e.now()) {
		if err := e.warmup(ctx); err != nil {
			return e.failStart(err)
		}
	} else {
		// A host clock outside the trusted range (no RTC before NTP sync,
		// or far in the future) would replay the wrong window. Skip the
		// replay, say so, and refuse records until the clock is sane.
		e.clockBad.Store(true)
		e.mu.Lock()
		e.s.WarmupTruncated = true
		e.mu.Unlock()
		e.log.Warn("engine: host clock outside the trusted range; warm-up skipped")
	}
	if err := e.restoreOpen(ctx); err != nil {
		return e.failStart(err)
	}
	e.lastPersist = e.now()

	e.ownerWG.Add(1)
	go e.ownerLoop()
	e.writerWG.Add(1)
	go e.writerLoop()
	e.tickerWG.Add(1)
	go e.tickerLoop()
	if e.space != nil {
		var sctx context.Context
		sctx, e.spaceCancel = context.WithCancel(e.rootCtx)
		e.spaceWG.Add(1)
		go e.spaceLoop(sctx)
	}

	e.gate.Lock()
	e.open = true
	e.gate.Unlock()
	e.mu.Lock()
	e.s.State = StateOK
	e.mu.Unlock()
	e.log.Info("engine started", "rules", len(e.rules), "sources", len(srcs), "queue", e.cfg.QueueSize)
	return nil
}

func (e *Engine) failStart(err error) error {
	e.mu.Lock()
	e.lifecycle = 2
	e.s.State = StateStopped
	e.mu.Unlock()
	e.cancel()
	e.log.Error("engine start failed", "class", errClass(err))
	return err
}

// Reload rebuilds per-source parser chains from the store. Records already
// queued for a removed source are counted as unknown and discarded. Source
// views for time-based rules refresh at the next Tick.
func (e *Engine) Reload(ctx context.Context) error {
	srcs, err := e.st.ListSources(ctx)
	if err != nil {
		return err
	}
	t := e.buildChains(srcs)
	e.chains.Store(t)
	// Forget intake counters of sources that are no longer configured, so
	// the bounded map holds only live sources. Their pending counts would be
	// discarded at the next fold anyway; they are counted the same way.
	e.prunedCounters.Add(e.counters.prune(func(id string) bool { _, ok := t.bySource[id]; return ok }))
	e.log.Info("engine sources reloaded", "sources", len(srcs))
	return nil
}

func (e *Engine) buildChains(srcs []store.Source) *chainTable {
	t := &chainTable{bySource: make(map[string][]parse.Parser, len(srcs))}
	unresolved := 0
	for _, s := range srcs {
		if !s.Enabled || !event.ValidID(s.ID) {
			continue
		}
		ps := make([]parse.Parser, 0, len(s.Parsers))
		for _, name := range s.Parsers {
			if p, ok := e.cfg.Parsers.Get(name); ok {
				ps = append(ps, p)
			} else {
				unresolved++
			}
		}
		t.bySource[s.ID] = ps
	}
	if unresolved > 0 {
		// Records for such sources fall through to Unsupported, which is counted.
		e.log.Warn("engine: configured parser names not registered", "count", unresolved)
	}
	return t
}

func (e *Engine) sourceViews(ctx context.Context, srcs []store.Source) ([]detect.SourceView, error) {
	stats, err := e.st.SourceStats(ctx)
	if err != nil {
		return nil, err
	}
	last := make(map[string]time.Time, len(stats))
	for _, s := range stats {
		last[s.Source] = s.LastReceipt
	}
	views := make([]detect.SourceView, 0, len(srcs))
	for _, s := range srcs {
		views = append(views, detect.SourceView{ID: s.ID, ExpectedEvery: s.ExpectedEvery, LastReceived: last[s.ID], Enabled: s.Enabled})
	}
	return views, nil
}

func (e *Engine) setViews(views []detect.SourceView) {
	for _, r := range e.rules {
		if sa, ok := r.(detect.SourceAware); ok {
			e.safe(r.ID(), func() { sa.SetSources(views) })
		}
	}
}

// restoreState loads persisted rule state. A rule whose state is missing,
// unreadable, inconsistent or refused by Import starts empty (fail closed:
// it re-enters its learning period) and the reason is logged by class only.
//
// A rule that judges restored times against the clock (timedImporter) is
// not imported while the engine clock is outside the trusted range (v8
// SE-2: importing at a 1970 boot clock clamped every baseline time to
// 1970, the first tick after the clock was corrected expired the whole
// baseline as older than its TTL, and the next save persisted the empty
// baseline). Its state is kept aside and imported at the first trusted
// tick or record (restoreDeferred); until then its state is not saved, so
// the persisted baseline stays as it was.
func (e *Engine) restoreState(ctx context.Context) {
	for _, r := range e.rules {
		sr, ok := r.(StatefulRule)
		if !ok {
			continue
		}
		b, gen, err := e.loadState(ctx, r.ID())
		if err != nil || b == nil {
			if err != nil {
				e.log.Warn("engine: persisted rule state rejected", "rule", r.ID())
			}
			continue
		}
		ierr := errStateFormat
		if ti, ok := r.(timedImporter); ok {
			now := e.now()
			if !store.TrustedTimeOK(now) {
				e.deferredState[r.ID()] = deferredRuleState{b: b, gen: gen}
				e.log.Warn("engine: host clock outside the trusted range; rule state restore deferred", "rule", r.ID())
				continue
			}
			e.safe(r.ID(), func() { ierr = ti.ImportAt(b, now) })
		} else {
			e.safe(r.ID(), func() { ierr = sr.Import(b) })
		}
		if ierr != nil {
			e.log.Warn("engine: persisted rule state rejected", "rule", r.ID())
			continue
		}
		e.stateGen[r.ID()] = gen
		e.stateSaved[r.ID()] = sha256.Sum256(b)
	}
}

var errStateFormat = errors.New("engine: persisted state unreadable")

// deferredRuleState is persisted rule state waiting for a trusted clock.
type deferredRuleState struct {
	b   []byte
	gen byte
}

// restoreDeferred imports the rule state restoreState deferred, at now (a
// trusted time). Owner goroutine only.
func (e *Engine) restoreDeferred(now time.Time) {
	if len(e.deferredState) == 0 {
		return
	}
	for _, r := range e.rules {
		d, ok := e.deferredState[r.ID()]
		if !ok {
			continue
		}
		delete(e.deferredState, r.ID())
		ierr := errStateFormat
		if ti, ok := r.(timedImporter); ok {
			e.safe(r.ID(), func() { ierr = ti.ImportAt(d.b, now) })
		}
		if ierr != nil {
			e.log.Warn("engine: persisted rule state rejected", "rule", r.ID())
			continue
		}
		e.stateGen[r.ID()] = d.gen
		e.stateSaved[r.ID()] = sha256.Sum256(d.b)
		e.log.Info("engine: deferred rule state restored", "rule", r.ID())
	}
	clear(e.deferredState)
}

func stateChunkKey(id string, gen byte, i int) string {
	return StateSettingPrefix + id + "." + string(gen) + "." + strconv.Itoa(i)
}

// loadState reads one rule's persisted state: the manifest at
// StateSettingPrefix+id names a generation, chunk count, length and SHA-256;
// the chunks are read, decoded and checked against them. A value starting
// with "{" is the single-setting format written before chunking.
func (e *Engine) loadState(ctx context.Context, id string) ([]byte, byte, error) {
	v, found, err := e.st.GetSetting(ctx, StateSettingPrefix+id)
	if err != nil || !found {
		return nil, 0, err
	}
	if strings.HasPrefix(v, "{") {
		return []byte(v), 0, nil
	}
	f := strings.Fields(v)
	if len(f) == 2 && f[0] == stateManifest && f[1] == "none" {
		return nil, 0, nil
	}
	if len(f) != 5 || f[0] != stateManifest || (f[1] != "a" && f[1] != "b") {
		return nil, 0, errStateFormat
	}
	n, err1 := strconv.Atoi(f[2])
	size, err2 := strconv.Atoi(f[3])
	sum, err3 := hex.DecodeString(f[4])
	if err1 != nil || err2 != nil || err3 != nil || n < 1 || n > MaxStateChunks || size < 1 || size > n*StateChunkBytes ||
		size <= (n-1)*StateChunkBytes || len(sum) != sha256.Size {
		return nil, 0, errStateFormat
	}
	gen := f[1][0]
	out := make([]byte, 0, size)
	for i := 0; i < n; i++ {
		c, ok, err := e.st.GetSetting(ctx, stateChunkKey(id, gen, i))
		if err != nil {
			return nil, 0, err
		}
		raw, derr := base64.StdEncoding.Strict().DecodeString(c)
		if !ok || derr != nil || len(raw) == 0 || len(raw) > StateChunkBytes || len(out)+len(raw) > size {
			return nil, 0, errStateFormat
		}
		out = append(out, raw...)
	}
	if got := sha256.Sum256(out); len(out) != size || hex.EncodeToString(got[:]) != strings.ToLower(f[4]) {
		return nil, 0, errStateFormat
	}
	return out, gen, nil
}

// persistState saves the state of every StatefulRule whose state changed
// since it was last saved or restored. The state is written as base64
// chunks under the other generation, then the manifest is switched to it in
// one setting write, so a failed or interrupted save leaves the previous
// complete state in place. With a store that writes many settings in one
// transaction (store.SQLite.PutSettings) chunks and manifest commit
// together, with one commit instead of one per chunk (a maximum-size
// baseline is about 1,250 chunks; one commit each did not fit the
// shutdown budget on a slow disk under ingest). Failures are counted in Status.StateSaveFailures.
// State larger than MaxStateBytes is not saved: the manifest is cleared (the
// next start relearns rather than loading stale state) and
// Status.StateTooLarge counts it. Not guaranteed: chunks of an older, larger
// generation stay in the settings table until overwritten (at most
// 2*MaxStateChunks per rule).
func (e *Engine) persistState(ctx context.Context) {
	put := func(k, v string) error {
		c, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		return e.st.PutSetting(c, k, v)
	}
	for _, r := range e.rules {
		sr, ok := r.(StatefulRule)
		if !ok {
			continue
		}
		id := r.ID()
		if _, ok := e.deferredState[id]; ok {
			// Restore still waits for a trusted clock: saving now would
			// replace the persisted state with an empty one.
			continue
		}
		var b []byte
		var err error
		e.safe(id, func() { b, err = sr.Export() })
		if err != nil || b == nil {
			continue
		}
		sum := sha256.Sum256(b)
		if prev, ok := e.stateSaved[id]; ok && prev == sum {
			continue
		}
		if len(b) > MaxStateBytes {
			e.o.stateTooLarge++
			delete(e.stateSaved, id)
			if err := put(StateSettingPrefix+id, stateManifest+" none"); err != nil {
				e.o.stateSaveFailures++
			}
			e.log.Warn("engine: rule state too large to save; persisted state cleared", "rule", id, "bytes", len(b))
			continue
		}
		gen := byte('a')
		if e.stateGen[id] == 'a' {
			gen = 'b'
		}
		n := (len(b) + StateChunkBytes - 1) / StateChunkBytes
		manifest := fmt.Sprintf("%s %c %d %d %s", stateManifest, gen, n, len(b), hex.EncodeToString(sum[:]))
		failed := false
		if sb, ok := e.st.(settingsBatcher); ok {
			// One transaction: chunks and manifest commit together.
			kvs := make([]store.SettingKV, 0, n+1)
			for i := 0; i < n; i++ {
				chunk := b[i*StateChunkBytes : min((i+1)*StateChunkBytes, len(b))]
				kvs = append(kvs, store.SettingKV{Key: stateChunkKey(id, gen, i), Value: base64.StdEncoding.EncodeToString(chunk)})
			}
			kvs = append(kvs, store.SettingKV{Key: StateSettingPrefix + id, Value: manifest})
			c, cancel := context.WithTimeout(ctx, stateSaveTimeout)
			failed = sb.PutSettings(c, kvs) != nil
			cancel()
		} else {
			for i := 0; i < n && !failed; i++ {
				chunk := b[i*StateChunkBytes : min((i+1)*StateChunkBytes, len(b))]
				failed = put(stateChunkKey(id, gen, i), base64.StdEncoding.EncodeToString(chunk)) != nil
			}
			if !failed {
				failed = put(StateSettingPrefix+id, manifest) != nil
			}
		}
		if failed {
			e.o.stateSaveFailures++
			e.log.Warn("engine: saving rule state failed; the previous saved state is kept", "rule", id)
			continue
		}
		e.stateGen[id] = gen
		e.stateSaved[id] = sum
	}
}

// warmup replays recent events through the rules with emission suppressed.
// It pages by receipt time; events sharing the boundary timestamp are
// de-duplicated by reference. The replay is bounded by WarmupLimit events
// and WarmupBudget of wall time. When the store can seek, the replay starts
// where the newest WarmupLimit events of the window begin, and if the rate
// measured so far would overrun the budget it skips forward (never back) to
// where the newest events that still fit begin: the events nearest to now
// matter most to the rules. Whenever events of the window are skipped, or
// the limit or budget stops the replay early, Status.WarmupTruncated is set.
func (e *Engine) warmup(ctx context.Context) error {
	window := e.now().Add(-detect.MaxWindow)
	since := window
	boundary := map[detect.EventRef]struct{}{}
	total, truncated := 0, false
	seeker, _ := e.st.(warmupSeeker)
	start := e.elapsed()
	seek := func(n int) error {
		if seeker == nil || n < 1 {
			return nil
		}
		at, err := seeker.WarmupSince(ctx, window, min(n, store.MaxWarmupSeek))
		if err != nil {
			return err
		}
		if at.After(since) {
			if total > 0 || at.After(window) {
				truncated = true
			}
			since = at
			clear(boundary)
		}
		return nil
	}
	if err := seek(e.cfg.WarmupLimit); err != nil {
		return err
	}
	step := e.cfg.WarmupBudget / 10
	nextPlan := step
	for total < e.cfg.WarmupLimit {
		used := e.elapsed().Sub(start)
		if used >= e.cfg.WarmupBudget {
			truncated = true
			break
		}
		if used >= nextPlan && total > 0 {
			// Re-plan every tenth of the budget: if the rest (at most
			// WarmupLimit-total events) would not fit at the rate so far,
			// skip forward to the newest events that do (10% margin).
			nextPlan = used + step
			rate := float64(total) / used.Seconds()
			left := e.cfg.WarmupBudget - used
			if float64(e.cfg.WarmupLimit-total) > rate*left.Seconds() {
				if err := seek(max(int(rate*left.Seconds()*0.9), e.warmupPage)); err != nil {
					return err
				}
			}
		}
		page := min(e.warmupPage, e.cfg.WarmupLimit-total)
		evs, err := e.st.RecentEvents(ctx, since, page)
		if err != nil {
			return err
		}
		progressed := false
		for i := range evs {
			ev := &evs[i].Event
			ref := detect.EventRef{Source: ev.Source, SourceEventID: ev.SourceEventID}
			if ev.Received.Before(since) {
				continue
			}
			if ev.Received.Equal(since) {
				if _, dup := boundary[ref]; dup {
					continue
				}
			} else {
				since = ev.Received
				clear(boundary)
			}
			boundary[ref] = struct{}{}
			progressed = true
			total++
			for _, r := range e.rules {
				fs := e.observe(r, ev)
				e.o.suppressed += uint64(len(fs))
			}
		}
		if len(evs) < page {
			break
		}
		if !progressed {
			truncated = true
			break
		}
	}
	if total >= e.cfg.WarmupLimit {
		truncated = true
	}
	d := e.elapsed().Sub(start)
	e.mu.Lock()
	e.s.WarmupEvents = total
	e.s.WarmupTruncated = truncated
	e.s.WarmupDuration = d
	e.s.Suppressed = e.o.suppressed
	e.mu.Unlock()
	if truncated {
		e.log.Warn("engine: warm-up truncated", "events", total, "duration", d.String())
	}
	return nil
}

func (e *Engine) restoreOpen(ctx context.Context) error {
	for _, r := range e.rules {
		or, ok := r.(openRestorer)
		if !ok {
			continue
		}
		var keys []string
		f := store.IncidentFilter{Status: []store.Status{store.StatusOpen, store.StatusAck}, RuleID: r.ID(), Limit: 200, IncludeSnoozed: true}
		for len(keys) < maxRestoreOpen {
			incs, err := e.st.ListIncidents(ctx, f)
			if err != nil {
				return err
			}
			for _, in := range incs {
				// The rule's group key (the source id for
				// source.silent), not the incident's Source field.
				if in.GroupKey != "" {
					keys = append(keys, in.GroupKey)
				}
			}
			if len(incs) < f.Limit || incs[len(incs)-1].ID <= 0 {
				break
			}
			f.Before = incs[len(incs)-1].ID
		}
		e.safe(r.ID(), func() { or.RestoreOpen(keys) })
	}
	return nil
}

// Stop closes intake, drains the queue, flushes the final batch and saves
// rule state. If ctx ends first, pending retries are abandoned, unflushed
// events are counted in Status.LostEvents, and ErrStopped is returned.
func (e *Engine) Stop(ctx context.Context) error {
	e.mu.Lock()
	if e.lifecycle != 1 {
		e.mu.Unlock()
		return ErrState
	}
	e.lifecycle = 2
	e.mu.Unlock()

	e.gate.Lock()
	e.open = false
	e.gate.Unlock()
	e.stopOnce.Do(func() { close(e.stopCh) })
	if e.spaceCancel != nil {
		e.spaceCancel()
	}

	done := make(chan struct{})
	go func() {
		e.spaceWG.Wait()
		e.tickerWG.Wait()
		e.ownerWG.Wait()
		e.writerWG.Wait()
		close(done)
	}()
	var err error
	select {
	case <-done:
	case <-ctx.Done():
		e.abortOne.Do(func() { close(e.abort) })
		e.cancel()
		<-done
		err = ErrStopped
	}
	e.cancel()
	e.mu.Lock()
	e.s.State = StateStopped
	e.s.Reason = ""
	lost, lostF := e.s.LostEvents, e.s.LostFindings
	e.mu.Unlock()
	if n, f := e.lostStopFull.Load(), e.lostStopFullFindings.Load(); n > 0 || f > 0 {
		e.log.Warn("engine: storage was full at stop; events and findings not stored", "lost_events", n, "lost_findings", f, "reason", "storage_full")
	}
	e.log.Info("engine stopped", "lost_events", lost, "lost_findings", lostF)
	return err
}

// stopping reports whether Stop has begun.
func (e *Engine) stopping() bool {
	select {
	case <-e.stopCh:
		return true
	default:
		return false
	}
}

// ---- owner goroutine ----

func (e *Engine) ownerLoop() {
	defer e.ownerWG.Done()
	flushT := time.NewTicker(e.cfg.BatchWait)
	defer flushT.Stop()
	for {
		select {
		case rec := <-e.queue:
			e.dequeue(&rec)
			e.process(&rec)
		case <-flushT.C:
			e.flushIfIdle()
		case <-e.idle:
			if e.wantFlush {
				e.flushIfIdle()
			}
		case m := <-e.tickCh:
			e.tick(m)
		case <-e.stopCh:
			for {
				select {
				case rec := <-e.queue:
					e.dequeue(&rec)
					e.process(&rec)
					continue
				default:
				}
				break
			}
			e.flush()
			close(e.writeCh)
			if e.cfg.PersistState {
				if e.clockStepped.Load() {
					// The clock is in doubt: saved state could carry
					// times from the wrong side of the step.
					e.o.stateSavesSkipped++
				} else {
					ctx, cancel := context.WithTimeout(e.rootCtx, stateSaveTimeout)
					e.persistState(ctx)
					cancel()
				}
			}
			e.publishOwner()
			return
		}
	}
}

func (e *Engine) ctr(m map[string]*store.SourceCounter, id string) *store.SourceCounter {
	c := m[id]
	if c == nil {
		c = &store.SourceCounter{Source: id}
		m[id] = c
	}
	return c
}

// process handles one record on the owner goroutine.
func (e *Engine) process(rec *parse.Record) {
	if !event.ValidID(rec.Source) {
		e.o.invalidRecords++
		return
	}
	chain, ok := e.chains.Load().bySource[rec.Source]
	if !ok {
		e.o.unknownSource++
		return
	}
	c := e.ctr(e.parseCtr, rec.Source)
	if len(rec.Body) > parse.MaxBody || len(rec.Line) > parse.MaxBody+512 {
		c.Oversize++
		return
	}
	if rec.Received.IsZero() {
		rec.Received = e.now()
	}
	if !store.TrustedTimeOK(rec.Received) {
		// The store refuses such times; keeping the record would sink its
		// batch. Refuse it alone, visibly.
		e.clockRejected.Add(1)
		e.clockBad.Store(true)
		return
	}
	e.clockBad.Store(false)
	e.restoreDeferred(rec.Received)
	if rec.Received.After(c.LastReceipt) {
		c.LastReceipt = rec.Received
	}
	ev, res := e.parseSafe(chain, rec)
	switch res {
	case parse.Parsed:
	case parse.Ignored:
		c.Ignored++
		return
	case parse.Malformed:
		c.Malformed++
		return
	default:
		c.Unsupported++
		return
	}
	// The trusted intake path owns identity and receipt time.
	if ev.Source != rec.Source {
		c.Malformed++
		e.o.invalidEvents++
		return
	}
	ev.Received = rec.Received
	ev.Raw = nil
	if e.retainRaw.Load() && len(rec.Line) > 0 {
		ev.Raw = append([]byte(nil), rec.Line[:min(len(rec.Line), event.MaxRawLen)]...)
	}
	if store.CheckEvent(&ev) != nil {
		c.Malformed++
		e.o.invalidEvents++
		return
	}
	c.Parsed++
	b := &e.batch.b
	if len(b.Events) == 0 && len(b.Findings) == 0 {
		e.batch.created = e.now()
	}
	b.Events = append(b.Events, ev)
	evp := &b.Events[len(b.Events)-1]
	e.batchBytes += eventCost(evp)
	for _, r := range e.rules {
		e.addFindings(e.observe(r, evp))
	}
	// addFindings may have flushed; look at the current batch.
	switch b = &e.batch.b; {
	case len(b.Events) >= e.cfg.BatchMaxBusy || len(b.Findings) >= e.cfg.BatchMax || e.batchBytes >= e.cfg.BatchMaxBytes:
		e.flush()
	case len(b.Events) >= e.cfg.BatchMax && !e.wantFlush:
		e.flushIfIdle()
	}
}

func (e *Engine) parseSafe(chain []parse.Parser, rec *parse.Record) (ev event.Event, res parse.Result) {
	defer func() {
		if recover() != nil {
			e.o.parserPanics++
			e.logPanic("parser:"+rec.Source, "engine: parser panicked", "source", rec.Source)
			ev, res = event.Event{}, parse.Malformed
		}
	}()
	ev, res, _ = parse.Chain(chain, rec)
	return ev, res
}

func (e *Engine) observe(r detect.Rule, ev *event.Event) (fs []detect.Finding) {
	id := r.ID()
	defer func() {
		if recover() != nil {
			e.rulePanicked(id)
			fs = nil
		}
	}()
	return r.Observe(ev)
}

// safe runs a call into rule id, counting and logging a panic.
func (e *Engine) safe(id string, f func()) {
	defer func() {
		if recover() != nil {
			e.rulePanicked(id)
		}
	}()
	f()
}

func (e *Engine) rulePanicked(id string) {
	e.o.rulePanics++
	e.ruleFailures.Add(1)
	e.logPanic("rule:"+id, "engine: rule panicked", "rule", id)
}

type panicLogState struct {
	last       time.Time
	suppressed uint64
}

// logPanic logs a panic once per key (rule id or parser source) and then at
// most once per ruleLogEvery, with the count suppressed since the last
// line. Only the key and the class are logged: never the panic value or
// event content (either may carry log text). Owner goroutine only.
func (e *Engine) logPanic(key, msg, attr, val string) {
	now := e.elapsed()
	st := e.panicLog[key]
	if st == nil {
		if e.panicLog == nil {
			e.panicLog = make(map[string]*panicLogState)
		}
		if len(e.panicLog) >= maxPanicLogKeys {
			return // counted in Status; the limiter stays bounded
		}
		e.panicLog[key] = &panicLogState{last: now}
		e.log.Error(msg, attr, val, "class", "panic", "first", true)
		return
	}
	if now.Sub(st.last) < ruleLogEvery {
		st.suppressed++
		return
	}
	e.log.Error(msg, attr, val, "class", "panic", "first", false, "suppressed", st.suppressed)
	st.last, st.suppressed = now, 0
}

func validFinding(f *detect.Finding) bool {
	return event.ValidID(f.RuleID) && f.GroupKey != "" && len(f.GroupKey) <= 256 && f.Title != "" &&
		len(f.Title) <= 256 && len(f.Evidence) <= detect.MaxEvidence && !f.At.IsZero() &&
		f.Severity >= detect.SevInfo && f.Severity <= detect.SevCritical &&
		f.Confidence >= detect.ConfLow && f.Confidence <= detect.ConfHigh
}

// addFindings checks findings with the store's rules, removes evidence
// references to events the store refused, and adds them to the batch,
// flushing whenever the batch holds BatchMax findings (one Tick can emit
// thousands).
func (e *Engine) addFindings(fs []detect.Finding) {
	for i := range fs {
		f := fs[i]
		if !e.stripLost(&f) {
			e.quarantinedFindings.Add(1)
			continue
		}
		if !validFinding(&f) || store.CheckFinding(&f) != nil {
			e.o.invalidFindings++
			e.ruleFailures.Add(1)
			continue
		}
		b := &e.batch.b
		if len(b.Events) == 0 && len(b.Findings) == 0 {
			e.batch.created = e.now()
		}
		b.Findings = append(b.Findings, f)
		if len(b.Findings) >= e.cfg.BatchMax {
			e.flush()
		}
	}
}

// stripLost removes references to events the store refused from f's
// evidence (on a copy: rules may share the slice). It reports false when f
// cited evidence and none of it was stored.
func (e *Engine) stripLost(f *detect.Finding) bool {
	if len(f.Evidence) == 0 || e.lost.empty() {
		return true
	}
	kept := make([]detect.EventRef, 0, len(f.Evidence))
	for _, r := range f.Evidence {
		if e.lost.has(r) {
			e.lostEvidenceRefs.Add(1)
			continue
		}
		kept = append(kept, r)
	}
	if len(kept) == len(f.Evidence) {
		return true
	}
	f.Evidence = kept
	return len(kept) > 0
}

func (e *Engine) tick(m tickMsg) {
	// Wall clock only: with a monotonic reading Before/After/Sub ignore a
	// step of the host clock (Go compares monotonic readings when both
	// times have one), and checkClockStep would never see it.
	m.now = m.now.Round(0)
	e.o.ticks++
	if !store.TrustedTimeOK(m.now) {
		// Rules keep their clocks monotonic: one tick at a far-future time
		// would stamp every later finding with it. Skip until the clock is
		// back in range.
		e.clockBad.Store(true)
		e.publishOwner()
		return
	}
	e.clockBad.Store(false)
	e.restoreDeferred(m.now)
	e.checkClockStep(m.now)
	if m.viewsOK {
		e.setViews(m.views)
	}
	for _, r := range e.rules {
		var fs []detect.Finding
		e.safe(r.ID(), func() { fs = r.Tick(m.now) })
		e.addFindings(fs)
	}
	if e.cfg.PersistState && m.now.Sub(e.lastPersist) >= e.cfg.StateEvery {
		e.lastPersist = m.now
		if e.clockStepped.Load() {
			e.o.stateSavesSkipped++
		} else {
			e.persistState(e.rootCtx)
		}
	}
	e.publishOwner()
	if len(e.batch.b.Findings) >= e.cfg.BatchMax {
		e.flush()
	}
}

// checkClockStep detects a backward step of the host clock: a tick more than
// ClockStepTolerance behind the newest tick time used. The step is counted,
// the clock is in doubt (Status.ClockStepped, ReasonClockStep, no rule-state
// saves) and the reference restarts at the new time, so a clock that was
// wrong ahead and is now corrected does not stay in doubt until it catches
// up. The doubt clears once ticks have advanced for ClockSettle with no
// further step. Times outside the trusted range never reach here (tick
// refuses them first). now and maxTick carry no monotonic reading (tick
// strips it), so the comparison is of wall-clock times.
func (e *Engine) checkClockStep(now time.Time) {
	switch {
	case !e.maxTick.IsZero() && now.Before(e.maxTick.Add(-ClockStepTolerance)):
		e.clockSteps.Add(1)
		e.clockStepped.Store(true)
		e.log.Warn("engine: host clock stepped back; rule state is not saved until it has settled",
			"step", e.maxTick.Sub(now).Round(time.Second).String())
		e.maxTick, e.stepAt = now, now
		// The periodic save compares against the new clock.
		e.lastPersist = now
		return
	case now.After(e.maxTick):
		e.maxTick = now
	}
	if e.clockStepped.Load() && now.Sub(e.stepAt) >= ClockSettle {
		e.clockStepped.Store(false)
		e.log.Info("engine: host clock settled after a backward step")
	}
}

// flushIfIdle hands the current batch to the writer only if that cannot
// block (only the owner sends on writeCh, so a free slot stays free).
// Otherwise it marks the batch due; the owner retries when the writer
// signals idle, and the batch keeps growing up to BatchMaxBusy meanwhile.
func (e *Engine) flushIfIdle() {
	if len(e.writeCh) < cap(e.writeCh) {
		e.flush()
		return
	}
	e.wantFlush = true
}

// flush folds counters into the current batch and hands it to the writer.
// It blocks while the writer is busy (backpressure) unless Stop's deadline
// has passed, in which case the batch is counted as lost.
func (e *Engine) flush() {
	e.wantFlush = false
	b := &e.batch.b
	known := e.chains.Load().bySource
	e.o.countersDiscarded += e.counters.fold(func(id string) *store.SourceCounter {
		if _, ok := known[id]; !ok {
			return nil
		}
		return e.ctr(e.parseCtr, id)
	})
	if len(e.parseCtr) > 0 {
		ids := make([]string, 0, len(e.parseCtr))
		for id := range e.parseCtr {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			c := e.parseCtr[id]
			b.Counters = append(b.Counters, *c)
			t := e.ctr(e.totals, id)
			addCounter(t, c)
		}
		clear(e.parseCtr)
	}
	if e.full.Load() && len(b.Counters) > 0 {
		// Storage is full: a batch queued behind the writer's full retry
		// would hold these counts until it commits. The writer commits the
		// pending set counter-only at every retry instead.
		e.keepCounters(b.Counters)
		b.Counters = nil
	}
	e.publishOwner()
	if len(b.Events) == 0 && len(b.Findings) == 0 && len(b.Counters) == 0 {
		return
	}
	p := e.batch
	if p.created.IsZero() {
		p.created = e.now()
	}
	e.batch = &pending{b: store.Batch{
		Events:   make([]event.Event, 0, e.cfg.BatchMax),
		Findings: make([]detect.Finding, 0, 4),
	}}
	e.batchBytes = 0
	select {
	case e.writeCh <- p:
	case <-e.abort:
		e.keepCounters(p.b.Counters)
		p.b.Counters = nil
		e.lose(&p.b)
	}
}

func addCounter(t, c *store.SourceCounter) {
	t.Parsed += c.Parsed
	t.Ignored += c.Ignored
	t.Unsupported += c.Unsupported
	t.Malformed += c.Malformed
	t.Oversize += c.Oversize
	t.Dropped += c.Dropped
	t.Refused += c.Refused
	if c.LastReceipt.After(t.LastReceipt) {
		t.LastReceipt = c.LastReceipt
	}
}

// publishOwner copies owner-only counters and rule stats into the snapshot.
func (e *Engine) publishOwner() {
	rs := make([]RuleStatus, 0, len(e.rules))
	var dropped, evicted, active, rebased uint64
	for _, r := range e.rules {
		var st detect.RuleStats
		e.safe(r.ID(), func() { st = r.Stats() })
		rs = append(rs, RuleStatus{ID: r.ID(), Revision: r.Revision(), RuleStats: st})
		dropped += st.Dropped
		evicted += st.Evicted
		active += st.EvictedActive
		rebased += st.ClockRebased
	}
	e.ruleDropped.Store(dropped + active)
	srcs := make([]SourceStatus, 0, len(e.totals))
	for id, c := range e.totals {
		srcs = append(srcs, SourceStatus{ID: id, Counters: *c})
	}
	sort.Slice(srcs, func(i, j int) bool { return srcs[i].ID < srcs[j].ID })
	e.mu.Lock()
	e.s.Rules = rs
	e.s.Sources = srcs
	e.s.UnknownSource = e.o.unknownSource
	e.s.InvalidRecords = e.o.invalidRecords
	e.s.InvalidEvents = e.o.invalidEvents
	e.s.InvalidFindings = e.o.invalidFindings
	e.s.ParserPanics = e.o.parserPanics
	e.s.RulePanics = e.o.rulePanics
	e.s.Suppressed = e.o.suppressed
	e.s.Ticks = e.o.ticks
	e.s.CountersDiscarded = e.o.countersDiscarded + e.s.uncertainCounters
	e.s.StateSaveFailures = e.o.stateSaveFailures
	e.s.StateTooLarge = e.o.stateTooLarge
	e.s.StateSavesSkipped = e.o.stateSavesSkipped
	e.s.RuleDropped = dropped
	e.s.RuleEvicted = evicted
	e.s.RuleEvictedActive = active
	e.s.RuleClockRebased = rebased
	e.mu.Unlock()
}

// ---- writer goroutine ----

func (e *Engine) writerLoop() {
	defer e.writerWG.Done()
	for {
		var p *pending
		if len(e.held) > 0 {
			// Batches taken off the hand-off during a full retry come
			// first: they were handed over before anything still in it.
			p, e.held[0] = e.held[0], nil
			e.held = e.held[1:]
			e.unhold(p)
		} else if e.writeClosed {
			break
		} else {
			var ok bool
			if p, ok = <-e.writeCh; !ok {
				break
			}
		}
		e.commit(p)
		select {
		case e.idle <- struct{}{}:
		default:
		}
	}
	e.finalCounters()
}

// errAborted reports that Stop's deadline passed while a batch was pending.
var errAborted = errors.New("engine: aborted")

// errStopFull reports that storage refused a batch as full after Stop
// began. The space loop has stopped, so nothing can make room before the
// process exits: retrying would only hold the shutdown until its deadline
// (v10 G3: a stop with a full store needed the whole 30 s and then
// SIGKILL). The batch is lost like an aborted one (it wraps errAborted)
// and counted in Status.LostAtStopFull.
var errStopFull = fmt.Errorf("%w: storage full at stop", errAborted)

// errSplitFull reports that the store was full and the batch holds more
// than BatchMax events or findings: it is retried in pieces of at most
// BatchMax of each, because a busy batch (up to BatchMaxBusy events) can be
// larger than the space a size-retention run frees, and would otherwise
// never fit.
var errSplitFull = errors.New("engine: full, split batch")

func (e *Engine) commit(p *pending) {
	err := e.apply(&p.b, p.created)
	switch {
	case err == nil:
		e.commitPendingCounters(e.rootCtx)
	case errors.Is(err, errSplitFull):
		e.commitSplit(p)
	case errors.Is(err, errAborted):
		e.keepCounters(p.b.Counters)
		p.b.Counters = nil
		e.lose(&p.b)
	default:
		e.bisect(p)
	}
}

// commitSplit commits a batch the store refused as full in pieces of at most
// BatchMax events and BatchMax findings, in order. Each finding travels in
// the piece that holds the newest event of this batch it cites (or a later
// one, so findings keep their order), never before it. So a piece commits an
// event together with the findings derived from it, as an unsplit batch
// does: if the process dies between pieces, the warm-up replay (which
// suppresses findings of stored events) does not lose findings. Findings
// citing no event of this batch go in the first piece. Its counters were
// already moved to the counter-only path by apply. A piece the store refuses
// as a whole goes through bisect, which records lost event references so
// later findings citing them are stripped or quarantined.
func (e *Engine) commitSplit(p *pending) {
	b := p.b
	step := max(e.cfg.BatchMax, 1)
	attach := findingAttach(&b)
	evDone, fDone := 0, 0 // items already committed, refused or lost
	piece := func(evHi, fHi int) bool {
		pb := store.Batch{Events: b.Events[evDone:evHi]}
		for i := fDone; i < fHi; i++ {
			f := b.Findings[i]
			if e.stripLost(&f) {
				pb.Findings = append(pb.Findings, f)
			} else {
				e.quarantinedFindings.Add(1)
			}
		}
		evDone, fDone = evHi, fHi
		if len(pb.Events) == 0 && len(pb.Findings) == 0 {
			return true
		}
		err := e.apply(&pb, p.created)
		switch {
		case err == nil:
			e.commitPendingCounters(e.rootCtx)
		case errors.Is(err, errAborted):
			e.lose(&pb)
			e.loseCounts(uint64(len(b.Events)-evDone), uint64(len(b.Findings)-fDone))
			return false
		default: // errSplitFull cannot happen: pieces hold at most BatchMax of each
			e.bisect(&pending{b: pb, created: p.created})
		}
		return true
	}
	evHi, fHi := 0, 0
	// Findings citing no event of this batch go with the first event.
	for fHi < len(b.Findings) && attach[fHi] < 0 {
		fHi++
	}
	for j := 0; j < len(b.Events); j++ {
		// The unit: event j and the findings attached to it.
		uf := fHi
		for uf < len(b.Findings) && attach[uf] <= j {
			uf++
		}
		if evHi-evDone+1 > step || uf-fDone > step {
			if !piece(evHi, fHi) {
				return
			}
		}
		evHi, fHi = j+1, uf
	}
	piece(len(b.Events), len(b.Findings))
}

// findingAttach returns, for each finding of b, the index of the newest
// event of b it cites, made non-decreasing so findings keep their order
// (-1: it cites no event of b).
func findingAttach(b *store.Batch) []int {
	at := make([]int, len(b.Findings))
	if len(b.Findings) == 0 {
		return at
	}
	idx := make(map[detect.EventRef]int, len(b.Events))
	for i := range b.Events {
		idx[detect.EventRef{Source: b.Events[i].Source, SourceEventID: b.Events[i].SourceEventID}] = i
	}
	prev := -1
	for i := range b.Findings {
		a := prev
		for _, r := range b.Findings[i].Evidence {
			if j, ok := idx[r]; ok && j > a {
				a = j
			}
		}
		at[i], prev = a, a
	}
	return at
}

// apply commits b, retrying storage errors (full, uncertain, other) until
// it commits or Stop's deadline passes (errAborted). A batch the store
// refuses as a whole (ErrInvalid, ErrConflict) is returned at once.
func (e *Engine) apply(b *store.Batch, created time.Time) error {
	backoff := e.cfg.RetryEvery
	for {
		full := false
		start := e.now()
		ctx, cancel := context.WithTimeout(e.rootCtx, commitTimeout)
		res, err := e.st.ApplyBatch(ctx, *b)
		cancel()
		if err == nil {
			e.committedOK(b, res, e.now().Sub(start), created)
			return nil
		}
		select {
		case <-e.abort:
			return errAborted
		default:
		}
		e.mu.Lock()
		e.s.LastCommitError = errClass(err)
		e.mu.Unlock()
		wait := backoff
		switch {
		case errors.Is(err, store.ErrFull):
			e.full.Store(true)
			e.setState(StateFull, ReasonStorageFull, true)
			e.kickSpace()
			// Keep drop and refusal counts durable while full: move this
			// batch's counters and the intake counts gathered since into
			// a counter-only commit, which the store accepts at the quota.
			if len(b.Events) > 0 || len(b.Findings) > 0 {
				e.keepCounters(b.Counters)
				b.Counters = nil
			}
			e.foldIntakePending()
			e.commitPendingCounters(e.rootCtx)
			// Detections must not wait behind refused events: findings
			// citing no event of this batch commit on their own.
			if len(b.Events) > 0 {
				e.commitFindingsWhileFull(b, nil)
			}
			if len(b.Events) == 0 && len(b.Findings) == 0 {
				return nil
			}
			if e.stopping() {
				e.stopFull.Store(true)
				return errStopFull
			}
			if len(b.Events) > e.cfg.BatchMax || len(b.Findings) > e.cfg.BatchMax {
				return errSplitFull
			}
			wait = e.cfg.RetryEvery
			full = true
		case errors.Is(err, store.ErrUncertain):
			e.mu.Lock()
			e.s.UncertainCommits++
			for i := range b.Counters {
				e.s.uncertainCounters += counterSum(&b.Counters[i])
			}
			e.mu.Unlock()
			b.Counters = nil
			e.setState(StateDegraded, ReasonUncertain, true)
		case errors.Is(err, store.ErrInvalid), errors.Is(err, store.ErrConflict):
			e.setState(StateDegraded, ReasonRejected, true)
			return err
		case errors.Is(err, store.ErrCorrupt):
			e.setState(StateDegraded, ReasonIntegrity, true)
			backoff = min(backoff*2, MaxRetryBackoff)
		default:
			e.setState(StateDegraded, ReasonStorageError, true)
			backoff = min(backoff*2, MaxRetryBackoff)
		}
		e.logRetry(err, wait)
		t := time.NewTimer(wait)
	waiting:
		for {
			// While full, batches handed over meanwhile are taken so
			// their findings can commit (pullWhileFull); otherwise the
			// owner stays blocked on the hand-off (backpressure).
			var pull chan *pending
			if full && !e.writeClosed && len(e.held) < maxHeld && e.heldBytes < e.heldBudget() {
				pull = e.writeCh
			}
			// Stop while full: one more attempt at once, then the batch
			// is lost (errStopFull) instead of waiting out RetryEvery
			// until Stop's deadline.
			var stopC chan struct{}
			if full {
				stopC = e.stopCh
			}
			select {
			case <-t.C:
				break waiting
			case <-e.spaceFreed:
				t.Stop()
				break waiting
			case <-stopC:
				t.Stop()
				break waiting
			case q, ok := <-pull:
				if !ok {
					e.writeClosed = true
					continue
				}
				e.pullWhileFull(q, b)
			case <-e.abort:
				t.Stop()
				return errAborted
			}
		}
	}
}

// retryLogEvery bounds the "batch commit failed, retrying" warning: the
// first failure of a class is logged at once, repeats at most once per
// interval with the count of retries not logged (v8 SE-1: a warning per
// retry flooded the log).
const retryLogEvery = time.Minute

// logRetry logs a failed commit that will be retried, rate-limited per
// error class. Writer goroutine only.
func (e *Engine) logRetry(err error, wait time.Duration) {
	class := errClass(err)
	now := e.elapsed()
	if class == e.retryLog.class && !e.retryLog.at.IsZero() && now.Sub(e.retryLog.at) < retryLogEvery && !now.Before(e.retryLog.at) {
		e.retryLog.skipped++
		return
	}
	e.log.Warn("engine: batch commit failed, retrying", "class", class, "retry_in", wait.String(), "not_logged", e.retryLog.skipped)
	e.retryLog.class, e.retryLog.at, e.retryLog.skipped = class, now, 0
}

// commitFindingsWhileFull commits, as findings-only batches (the store
// accepts them within its findings reserve at the quota), the findings of b
// that cite no event still waiting to commit (an event of b, of cur, the
// batch being retried, or of a held batch): their evidence is already
// stored (or was pruned by size retention), or they have none
// (source.silent). Committed findings leave b; the others, and any the
// store does not accept (full past the reserve), stay in b, which keeps its
// events-then-findings order. Writer goroutine only.
func (e *Engine) commitFindingsWhileFull(b, cur *store.Batch) {
	if len(b.Findings) == 0 {
		return
	}
	in := make(map[detect.EventRef]struct{}, len(b.Events))
	for i := range b.Events {
		in[detect.EventRef{Source: b.Events[i].Source, SourceEventID: b.Events[i].SourceEventID}] = struct{}{}
	}
	if cur != nil && cur != b {
		for i := range cur.Events {
			in[detect.EventRef{Source: cur.Events[i].Source, SourceEventID: cur.Events[i].SourceEventID}] = struct{}{}
		}
	}
	var free, keep []detect.Finding
	for _, f := range b.Findings {
		cites := false
		for _, r := range f.Evidence {
			if _, ok := in[r]; ok {
				cites = true
				break
			}
			if e.heldRefs[r] > 0 {
				cites = true
				break
			}
		}
		if cites {
			keep = append(keep, f)
		} else {
			free = append(free, f)
		}
	}
	if len(free) == 0 {
		return
	}
	back := e.commitFindingsOnly(free)
	b.Findings = append(back, keep...)
}

// commitFindingsOnly commits fs findings-only in chunks of BatchMax (one
// attempt each) and returns the findings not committed, in order.
func (e *Engine) commitFindingsOnly(fs []detect.Finding) (back []detect.Finding) {
	step := max(e.cfg.BatchMax, 1)
	for lo := 0; lo < len(fs); lo += step {
		chunk := fs[lo:min(lo+step, len(fs))]
		ctx, cancel := context.WithTimeout(e.rootCtx, commitTimeout)
		res, err := e.st.ApplyBatch(ctx, store.Batch{Findings: chunk})
		cancel()
		if err != nil {
			back = append(back, chunk...)
			continue
		}
		e.findingsWhileFull.Add(uint64(len(chunk)))
		e.mu.Lock()
		e.s.Batches++
		e.s.FindingsCommitted += uint64(len(chunk))
		e.s.NewIncidents += uint64(len(res.NewIncidents))
		e.s.FindingsCoalesced += uint64(max(res.Coalesced, 0))
		e.mu.Unlock()
	}
	return back
}

// pullWhileFull takes a batch handed over while the writer retries a full
// commit of cur: its counters go to the counter-only path, its findings
// citing no event still waiting to commit commit at once
// (commitFindingsWhileFull), and what is left is held and committed, in
// order, after the current batch. Writer goroutine only.
func (e *Engine) pullWhileFull(q *pending, cur *store.Batch) {
	e.keepCounters(q.b.Counters)
	q.b.Counters = nil
	e.commitFindingsWhileFull(&q.b, cur)
	if len(q.b.Events) == 0 && len(q.b.Findings) == 0 {
		return
	}
	e.hold(q)
}

// heldBudget bounds the memory of held batches: twice the queue's byte
// budget (an event can cost up to about twice the record it was parsed
// from) plus one batch, so every record queued when storage filled fits
// and the owner never blocks on the hand-off during one full episode.
func (e *Engine) heldBudget() int64 { return 2*e.cfg.QueueBytes + int64(e.cfg.BatchMaxBytes) }

func batchCost(b *store.Batch) int64 {
	var n int64
	for i := range b.Events {
		n += int64(eventCost(&b.Events[i]))
	}
	for i := range b.Findings {
		n += findingCost + refCost*int64(len(b.Findings[i].Evidence))
	}
	return n
}

// hold appends q to the held batches. Writer goroutine only.
func (e *Engine) hold(q *pending) {
	e.held = append(e.held, q)
	q.cost = batchCost(&q.b)
	e.heldBytes += q.cost
	if len(q.b.Events) > 0 && e.heldRefs == nil {
		e.heldRefs = make(map[detect.EventRef]uint32)
	}
	for i := range q.b.Events {
		e.heldRefs[detect.EventRef{Source: q.b.Events[i].Source, SourceEventID: q.b.Events[i].SourceEventID}]++
	}
	e.publishHeld()
}

// unhold releases p, taken off the held batches to be committed. Writer
// goroutine only.
func (e *Engine) unhold(p *pending) {
	e.heldBytes -= p.cost
	p.cost = 0
	for i := range p.b.Events {
		k := detect.EventRef{Source: p.b.Events[i].Source, SourceEventID: p.b.Events[i].SourceEventID}
		if n := e.heldRefs[k]; n > 1 {
			e.heldRefs[k] = n - 1
		} else {
			delete(e.heldRefs, k)
		}
	}
	if len(e.held) == 0 {
		e.heldRefs = nil // release the map's memory after a full episode
	}
	e.publishHeld()
}

func (e *Engine) publishHeld() {
	e.mu.Lock()
	e.s.HeldBatches, e.s.HeldBytes = len(e.held), e.heldBytes
	e.mu.Unlock()
}

func counterSum(c *store.SourceCounter) uint64 {
	return c.Parsed + c.Ignored + c.Unsupported + c.Malformed + c.Oversize + c.Dropped + c.Refused
}

// bisect retries a batch the store refused as a whole, item by item: events
// first (so findings can cite them), then findings with references to
// refused events removed, then counters. Each group is committed in halves
// until the refused items stand alone; only those are dropped and counted.
func (e *Engine) bisect(p *pending) {
	e.rejectedBatches.Add(1)
	b := p.b
	e.log.Warn("engine: batch rejected by store; retrying item by item",
		"events", len(b.Events), "findings", len(b.Findings), "counters", len(b.Counters))

	rej, left := e.splitApply(len(b.Events), func(lo, hi int) store.Batch { return store.Batch{Events: b.Events[lo:hi]} }, p.created)
	for _, i := range rej {
		e.lost.add(detect.EventRef{Source: b.Events[i].Source, SourceEventID: b.Events[i].SourceEventID})
	}
	e.quarantinedEvents.Add(uint64(len(rej)))
	if left > 0 {
		e.loseCounts(uint64(left), uint64(len(b.Findings)))
		return
	}
	fs := make([]detect.Finding, 0, len(b.Findings))
	for i := range b.Findings {
		f := b.Findings[i]
		if e.stripLost(&f) {
			fs = append(fs, f)
		} else {
			e.quarantinedFindings.Add(1)
		}
	}
	rej, left = e.splitApply(len(fs), func(lo, hi int) store.Batch { return store.Batch{Findings: fs[lo:hi]} }, p.created)
	e.quarantinedFindings.Add(uint64(len(rej)))
	if left > 0 {
		e.loseCounts(0, uint64(left))
		return
	}
	cs := b.Counters
	rej, left = e.splitApply(len(cs), func(lo, hi int) store.Batch { return store.Batch{Counters: cs[lo:hi]} }, p.created)
	var dropped uint64
	for _, i := range rej {
		dropped += counterSum(&cs[i])
	}
	if left > 0 {
		// Stop's deadline passed: which counters were applied is unknown,
		// so all of them are reported (an upper bound).
		for i := range cs {
			dropped += counterSum(&cs[i])
		}
	}
	e.rejectedCounters.Add(dropped)
}

// splitApply commits items [0,n) in batches built by build, halving any
// batch the store refuses until single items remain. It returns the indices
// refused alone and, if Stop's deadline passed, how many items were left
// unresolved.
func (e *Engine) splitApply(n int, build func(lo, hi int) store.Batch, created time.Time) (rejected []int, unresolved int) {
	stack := [][2]int{{0, n}}
	for len(stack) > 0 {
		r := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if r[0] >= r[1] {
			continue
		}
		b := build(r[0], r[1])
		err := e.apply(&b, created)
		switch {
		case err == nil:
		case errors.Is(err, errAborted):
			unresolved = r[1] - r[0]
			for _, s := range stack {
				unresolved += s[1] - s[0]
			}
			return rejected, unresolved
		case r[1]-r[0] == 1:
			rejected = append(rejected, r[0])
		default:
			mid := r[0] + (r[1]-r[0])/2
			stack = append(stack, [2]int{mid, r[1]}, [2]int{r[0], mid})
		}
	}
	return rejected, 0
}

func (e *Engine) committedOK(b *store.Batch, res store.BatchResult, latency time.Duration, created time.Time) {
	wasFull := e.full.Swap(false)
	e.committed.Add(uint64(len(b.Events)))
	e.mu.Lock()
	e.s.Batches++
	e.s.EventsCommitted += uint64(len(b.Events))
	e.s.FindingsCommitted += uint64(len(b.Findings))
	e.s.Inserted += uint64(max(res.Inserted, 0))
	e.s.Duplicates += uint64(max(res.Duplicates, 0))
	e.s.Conflicts += uint64(max(res.Conflicts, 0))
	e.s.NewIncidents += uint64(len(res.NewIncidents))
	e.s.FindingsCoalesced += uint64(max(res.Coalesced, 0))
	e.s.LastBatchLatency = latency
	e.s.LastBatchAt = e.now()
	e.s.EndToEndLatency = e.now().Sub(created)
	if e.s.State == StateFull || e.s.State == StateDegraded {
		e.s.State, e.s.Reason = StateOK, ""
	}
	e.mu.Unlock()
	if wasFull {
		e.log.Info("engine: storage accepting again")
	}
}

func (e *Engine) lose(b *store.Batch) { e.loseCounts(uint64(len(b.Events)), uint64(len(b.Findings))) }

func (e *Engine) loseCounts(events, findings uint64) {
	if e.stopFull.Load() {
		e.lostStopFull.Add(events)
		e.lostStopFullFindings.Add(findings)
	}
	e.mu.Lock()
	e.s.LostEvents += events
	e.s.LostFindings += findings
	e.mu.Unlock()
}

func (e *Engine) setState(s State, reason string, commitError bool) {
	e.mu.Lock()
	if e.s.State != StateStopped {
		e.s.State, e.s.Reason = s, reason
	}
	if commitError {
		e.s.CommitErrors++
	}
	e.mu.Unlock()
}

// ---- ticker goroutine ----

func (e *Engine) tickerLoop() {
	defer e.tickerWG.Done()
	tick := time.NewTicker(e.cfg.TickEvery)
	defer tick.Stop()
	rate := time.NewTicker(time.Second)
	defer rate.Stop()
	bpT := time.NewTicker(e.sampleEvery)
	defer bpT.Stop()
	lastN, lastAt := e.committed.Load(), e.now()
	send := func() {
		m := tickMsg{now: e.now()}
		ctx, cancel := context.WithTimeout(e.rootCtx, queryTimeout)
		if srcs, err := e.st.ListSources(ctx); err == nil {
			if v, err := e.sourceViews(ctx, srcs); err == nil {
				m.views, m.viewsOK = v, true
			}
		}
		cancel()
		select {
		case e.tickCh <- m:
		case <-e.stopCh:
		}
	}
	send() // first tick at start anchors time-based rules
	for {
		select {
		case <-e.stopCh:
			return
		case <-tick.C:
			send()
		case <-bpT.C:
			e.sampleBackpressure()
		case <-rate.C:
			n, at := e.committed.Load(), e.now()
			if d := at.Sub(lastAt); d > 0 {
				r := float64(n-lastN) / d.Seconds()
				e.mu.Lock()
				e.s.EventsPerSecond = r
				e.mu.Unlock()
			}
			lastN, lastAt = n, at
		}
	}
}

// errClass names an error by its store sentinel, never by its text.
func errClass(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, store.ErrFull):
		return "full"
	case errors.Is(err, store.ErrUncertain):
		return "uncertain"
	case errors.Is(err, store.ErrInvalid):
		return "invalid"
	case errors.Is(err, store.ErrConflict):
		return "conflict"
	case errors.Is(err, store.ErrCorrupt):
		return "corrupt"
	case errors.Is(err, store.ErrNotFound):
		return "not_found"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "other"
	}
}
