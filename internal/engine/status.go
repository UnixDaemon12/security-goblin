package engine

import (
	"slices"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// State is the engine's visible health.
type State string

const (
	StateStarting State = "starting"
	StateOK       State = "ok"
	StateDegraded State = "degraded" // storage errors, uncertain commits, clock or backpressure (see Reason)
	StateFull     State = "full"     // storage quota reached; intake refused
	StateStopped  State = "stopped"
)

// Fixed-vocabulary reasons; never error text.
const (
	ReasonStorageFull  = "storage full"
	ReasonUncertain    = "commit outcome uncertain"
	ReasonRejected     = "batch rejected by storage"
	ReasonStorageError = "storage error"
	ReasonClock        = "host clock outside the trusted range"
	// ReasonBackpressure: the intake queue is near full (records or bytes)
	// or intake dropped records recently (see Status.Backpressure for the
	// hysteresis).
	ReasonBackpressure = "intake backpressure"
	// ReasonStorageFullEvidence: full, and size-based retention found only
	// protected events (incident evidence, or the last minutes) to delete.
	ReasonStorageFullEvidence = "storage full of incident evidence"
	// ReasonStorageFullRecent: full, and what size-based retention cannot
	// delete is mostly events from inside the recent floor (the last few
	// minutes): the size cap is too small for the ingest rate.
	ReasonStorageFullRecent = "storage full of recent events"
	// ReasonRuleCapacity: a detection rule hit its tracking capacity and
	// did not track some events, or forgot keys still inside its window
	// to admit new ones (Status.RuleCapacity, RuleDropped,
	// RuleEvictedActive).
	ReasonRuleCapacity = "rule capacity exceeded"
	// ReasonClockStep: the host clock stepped back by more than
	// ClockStepTolerance (Status.ClockStepped, ClockSteps).
	ReasonClockStep = "host clock stepped back"
	// ReasonIntegrity: the store's integrity check failed (or could not
	// run); writes refused. Shown as soon as the store reports it
	// (Status.Storage.Integrity), not only after a refused commit.
	ReasonIntegrity = "storage integrity check failed"
	// ReasonRuleFailure: rule panics or invalid rule findings are rising
	// (Status.RuleFailure; hysteresis as for RuleCapacity).
	ReasonRuleFailure = "rule failure"
	// ReasonStorageFullNoRoom: full below the high watermark: a batch did
	// not fit, and the size-retention run it forced deleted every event it
	// may delete without making room for it (store.SpaceForcedNoRoom).
	ReasonStorageFullNoRoom = "storage full and retention cannot make room"
)

// RuleStatus is one rule's capacity view: ID, Revision and the rule's own
// figures (detect.RuleStats: Entries tracked keys, Capacity, Dropped,
// Evicted, EvictedActive, ClockRebased), all since engine start.
type RuleStatus struct {
	ID       string
	Revision uint16
	detect.RuleStats
}

// SourceStatus holds per-source counters accumulated since engine start
// (parse results and intake counts). Lifetime totals are in the store.
type SourceStatus struct {
	ID       string
	Counters store.SourceCounter
}

// Status is a point-in-time snapshot. It holds counts, ids and timings only:
// no event content, no secrets.
type Status struct {
	State  State
	Reason string

	QueueDepth    int
	QueueCapacity int
	// QueueBytes is the memory charged to queued records (Line, Body,
	// header strings and a fixed per-record overhead); Offer refuses a
	// record that would take it past QueueBytesCapacity (Config.QueueBytes),
	// counted as a drop like a full queue.
	QueueBytes         int64
	QueueBytesCapacity int64
	EventsPerSecond    float64       // committed events, sampled each second
	LastBatchLatency   time.Duration // ApplyBatch duration of the last commit
	EndToEndLatency    time.Duration // first event in batch to commit, last commit
	LastBatchAt        time.Time

	Batches           uint64
	EventsCommitted   uint64
	FindingsCommitted uint64
	Inserted          uint64
	Duplicates        uint64
	Conflicts         uint64
	NewIncidents      uint64
	// FindingsCoalesced counts, of FindingsCommitted, findings the store
	// folded into an open incident's counters as repeats (no finding row;
	// see store.EvidencePolicy).
	FindingsCoalesced uint64

	CommitErrors uint64 // failed ApplyBatch attempts
	// LastCommitError names the last failed attempt's class (fixed
	// vocabulary: full, uncertain, invalid, conflict, corrupt, timeout,
	// canceled, other); "" if none failed.
	LastCommitError  string
	UncertainCommits uint64
	LostEvents       uint64 // accepted but never committed (Stop deadline passed, or storage full at Stop)
	// LostAtStopFull counts, of LostEvents, events lost because storage
	// was full when Stop began: with the space loop stopped nothing can
	// make room, so Stop does not wait for its deadline (reason
	// "storage_full" in the stop log).
	LostAtStopFull uint64
	LostFindings   uint64
	// LostFindingsAtStopFull counts, of LostFindings, findings lost because
	// storage was full when Stop began (as LostAtStopFull for events).
	LostFindingsAtStopFull uint64
	CountersDiscarded      uint64 // counter increments dropped (unknown or removed source, uncertain commit, refused by the store)

	// A batch the store refused as a whole is retried item by item
	// (RejectedBatches); only the items it refuses alone are dropped.
	RejectedBatches     uint64
	QuarantinedEvents   uint64 // events the store refused on their own
	QuarantinedFindings uint64 // findings the store refused on their own, or whose every evidence event was refused
	LostEvidenceRefs    uint64 // evidence references removed from findings because the event was refused

	// ClockRejected counts records refused because their trusted receipt
	// time was outside the store's range (host clock before 1971 or after
	// 2200). While the clock is out of range the state is degraded with
	// ReasonClock and rule ticks are skipped.
	ClockRejected uint64

	// Intake drops, counted live when intake reports them (not when a batch
	// commits), so they stay visible while storage is full. IntakeDropped
	// is every drop since start; IntakeDroppedRecent those in the last
	// BackpressureWindow samples. RefusedWhileFull counts Offer refusals
	// because storage was full (intake counts each as a drop too).
	IntakeDropped       uint64
	IntakeDroppedRecent uint64
	RefusedWhileFull    uint64
	// Backpressure is true while the queue is near full or intake is
	// dropping records (hysteresis: it clears after 30 quiet samples). An
	// otherwise ok state then reads degraded with ReasonBackpressure.
	Backpressure bool
	// IntakeDeferred counts records a listener kept and offered again later
	// after the engine refused them (the file tailer stops at a refused line
	// and retries it next poll). A delay, not a loss.
	IntakeDeferred uint64
	// RefusedBytes counts Offer refusals because the queue's byte budget
	// (QueueBytesCapacity) was reached (intake counts each as a drop too).
	RefusedBytes uint64
	// CountersWhileFull counts counter increments (drops, refusals, parse
	// results) committed on their own while storage was full.
	CountersWhileFull uint64

	// Storage is the store's maintenance state (integrity check, size-based
	// retention) when the store reports it; zero otherwise.
	Storage store.MaintStatus

	// ClockSteps counts backward steps of the host clock (a tick more than
	// ClockStepTolerance behind the newest tick time used). ClockStepped is
	// true from a step until ticks have advanced normally for
	// ClockSettle; meanwhile the state reads degraded with ReasonClockStep
	// and rule state is not persisted (StateSavesSkipped counts skips).
	ClockSteps        uint64
	ClockStepped      bool
	StateSavesSkipped uint64

	StateSaveFailures uint64 // persisted rule state saves that failed (previous state kept)
	StateTooLarge     uint64 // saves skipped because state exceeded MaxStateBytes (persisted state cleared)

	WarmupEvents    int
	WarmupTruncated bool          // events of the window were skipped, or the limit or budget stopped the replay
	WarmupDuration  time.Duration // wall time of the replay
	Suppressed      uint64        // findings suppressed during warm-up
	Ticks           uint64        // rule ticks run

	UnknownSource   uint64 // records for a source not (or no longer) configured
	InvalidRecords  uint64 // records with an invalid source id
	InvalidEvents   uint64 // parser output that failed validation (counted as malformed too)
	InvalidFindings uint64 // rule output that failed validation
	ParserPanics    uint64
	RulePanics      uint64
	// Rule capacity, summed over all rules since engine start (Rules holds
	// each rule's own figures). RuleDropped counts events a rule did not
	// track because it was at capacity. RuleEvictedActive counts, of
	// RuleEvicted, keys evicted while still inside their rule's window
	// (partial counts a slow attack needed; v7 DN-06). RuleCapacity is
	// true while RuleDropped or RuleEvictedActive grew recently
	// (hysteresis as for Backpressure); an otherwise ok state then reads
	// degraded with ReasonRuleCapacity.
	RuleDropped       uint64
	RuleEvicted       uint64 // tracked keys a rule evicted to make room
	RuleEvictedActive uint64
	RuleClockRebased  uint64 // times a rule rebased its clock after a backward step
	RuleCapacity      bool
	// RuleFailure is true while RulePanics or InvalidFindings grew
	// recently (same hysteresis); an otherwise ok state then reads
	// degraded with ReasonRuleFailure. Each rule's first panic is logged
	// (rule id only), later ones at most once per ruleLogEvery.
	RuleFailure bool
	// FindingsWhileFull counts findings committed on their own while
	// storage was full (they cite no event that was waiting with them, or
	// none at all), so detections are not held behind refused events.
	FindingsWhileFull uint64
	// HeldBatches and HeldBytes are the batches (and the memory charged to
	// them) the writer took off the hand-off while storage is full, to be
	// committed after the batch it retries; bounded by memory (twice
	// QueueBytesCapacity plus one batch) so the owner keeps running rules
	// while full.
	HeldBatches        int
	HeldBytes          int64
	UnattributedIntake uint64 // intake counts with no source (unknown peer)
	CounterOverflow    uint64 // intake counts beyond MaxCounterSources
	uncertainCounters  uint64
	Rules              []RuleStatus
	Sources            []SourceStatus
}

// Status returns a snapshot. Safe for concurrent use.
func (e *Engine) Status() Status {
	e.mu.Lock()
	s := e.s
	s.Rules = slices.Clone(e.s.Rules)
	s.Sources = slices.Clone(e.s.Sources)
	// Intake counts the writer folded while storage was full (or at Stop).
	for id, w := range e.wtotals {
		i := slices.IndexFunc(s.Sources, func(x SourceStatus) bool { return x.ID == id })
		if i < 0 {
			s.Sources = append(s.Sources, SourceStatus{ID: id, Counters: *w})
			continue
		}
		addCounter(&s.Sources[i].Counters, w)
	}
	e.mu.Unlock()
	slices.SortFunc(s.Sources, func(a, b SourceStatus) int { return strings.Compare(a.ID, b.ID) })
	s.QueueDepth = len(e.queue)
	s.QueueCapacity = cap(e.queue)
	s.QueueBytes = max(e.queueBytes.Load(), 0)
	s.QueueBytesCapacity = e.cfg.QueueBytes
	s.IntakeDeferred = e.counters.deferred.Load()
	s.RefusedBytes = e.refusedBytes.Load()
	s.ClockSteps = e.clockSteps.Load()
	s.ClockStepped = e.clockStepped.Load()
	s.UnattributedIntake = e.counters.unattributed.Load()
	s.CounterOverflow = e.counters.overflow.Load()
	s.uncertainCounters = 0
	s.RejectedBatches = e.rejectedBatches.Load()
	s.QuarantinedEvents = e.quarantinedEvents.Load()
	s.QuarantinedFindings = e.quarantinedFindings.Load()
	s.LostEvidenceRefs = e.lostEvidenceRefs.Load()
	s.ClockRejected = e.clockRejected.Load()
	s.CountersDiscarded += e.rejectedCounters.Load() + e.prunedCounters.Load() + e.lostCounters.Load()
	s.IntakeDropped = e.counters.dropped.Load()
	s.RefusedWhileFull = e.refusedFull.Load()
	s.CountersWhileFull = e.countersWhileFull.Load()
	s.FindingsWhileFull = e.findingsWhileFull.Load()
	s.LostAtStopFull = e.lostStopFull.Load()
	s.LostFindingsAtStopFull = e.lostStopFullFindings.Load()
	if e.space != nil {
		s.Storage = e.space.MaintStatus()
	}
	integrityBad := s.Storage.Integrity == store.IntegrityFailed || s.Storage.Integrity == store.IntegrityCheckError
	switch {
	case s.State == StateStopped || s.State == StateStarting:
	case integrityBad:
		// The store refuses every write from now on: say so at once,
		// not only after the next commit is refused.
		s.State, s.Reason = StateDegraded, ReasonIntegrity
	case s.State == StateFull && s.Storage.SpaceProtectedOnly:
		s.Reason = ReasonStorageFullEvidence
	case s.State == StateFull && s.Storage.SpaceRecentOnly:
		s.Reason = ReasonStorageFullRecent
	case s.State == StateFull && s.Storage.SpaceForcedNoRoom:
		s.Reason = ReasonStorageFullNoRoom
	case s.State != StateOK:
	case e.clockBad.Load():
		s.State, s.Reason = StateDegraded, ReasonClock
	case s.ClockStepped:
		s.State, s.Reason = StateDegraded, ReasonClockStep
	case s.Backpressure:
		s.State, s.Reason = StateDegraded, ReasonBackpressure
	case s.RuleFailure:
		s.State, s.Reason = StateDegraded, ReasonRuleFailure
	case s.RuleCapacity:
		s.State, s.Reason = StateDegraded, ReasonRuleCapacity
	}
	return s
}

// Reasons lists every fixed reason text the engine can report. Consumers
// (notifier health codes, web wording) test their maps against it, and
// TestReasonsListsEveryConstant keeps it complete.
func Reasons() []string {
	return []string{ReasonStorageFull, ReasonUncertain, ReasonRejected, ReasonStorageError, ReasonClock,
		ReasonBackpressure, ReasonStorageFullEvidence, ReasonRuleCapacity, ReasonClockStep, ReasonIntegrity,
		ReasonRuleFailure, ReasonStorageFullRecent, ReasonStorageFullNoRoom}
}
