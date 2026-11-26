package web

import (
	"context"
	"strconv"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// StatusProvider reports the detection engine's health. The serve command
// adapts engine.Status to it; tests use a fake. It must be cheap and safe
// for concurrent use (it is called on every dashboard view).
type StatusProvider interface {
	EngineStatus() EngineStatus
}

// EngineStatus is what the web layer shows about the engine: counts, states
// and timings only, no event content.
type EngineStatus struct {
	State            string // fixed vocabulary from the engine: starting, ok, degraded, full, stopped
	Reason           string // fixed vocabulary, never error text
	QueueDepth       int
	QueueCapacity    int
	EventsPerSecond  float64
	LastBatchAt      time.Time // zero = no batch committed yet
	LastBatchLatency time.Duration
	EndToEndLatency  time.Duration // first event of the last batch to its commit
	EventsCommitted  uint64
	LostEvents       uint64 // accepted but never committed: only events still queued when the Stop deadline passed
	CommitErrors     uint64

	// Items the store refused. A batch refused as a whole is retried item
	// by item (RejectedBatches); only the items refused on their own are
	// dropped and counted here, never in LostEvents.
	RejectedBatches     uint64
	QuarantinedEvents   uint64
	QuarantinedFindings uint64
	LostEvidenceRefs    uint64 // evidence references removed because their event was refused

	ClockRejected     uint64 // records refused: host clock outside the trusted range
	StateSaveFailures uint64 // rule state saves that failed (previous state kept)
	StateTooLarge     uint64 // rule state saves skipped as too large (persisted state cleared)
	CountersDiscarded uint64 // per-source counter increments that could not be stored

	// LastCommitError is the last failed commit's class (fixed vocabulary:
	// full, uncertain, invalid, conflict, corrupt, timeout, canceled,
	// other); "" when none failed.
	LastCommitError string

	// Intake drops counted live (they stay visible while storage is full):
	// every drop since start, those in the recent backpressure window, and
	// Offer refusals because storage was full.
	IntakeDropped       uint64
	IntakeDroppedRecent uint64
	RefusedWhileFull    uint64
	CountersWhileFull   uint64 // counter increments committed on their own while storage was full
	Backpressure        bool   // queue near full or intake dropping records (with hysteresis)

	WarmupEvents    int
	WarmupDuration  time.Duration
	WarmupTruncated bool // the replay skipped events or hit its limit or budget

	RulePanics      uint64
	InvalidFindings uint64 // rule output that failed validation

	// Memory bound of the queue (bytes of queued records) and refusals at it.
	QueueBytes         int64
	QueueBytesCapacity int64
	RefusedBytes       uint64
	IntakeDeferred     uint64 // records a file tailer kept and offered again later (not lost)

	// Host clock steps backwards; rule state is not saved while in doubt.
	ClockSteps        uint64
	ClockStepped      bool
	StateSavesSkipped uint64

	ParserPanics     uint64
	UncertainCommits uint64
	LostFindings     uint64
	// Events and findings lost because storage was full when the engine
	// stopped (nothing could make room; see engine.Status).
	LostAtStopFull         uint64
	LostFindingsAtStopFull uint64

	// Rule capacity: keys refused (blind spot), keys evicted to make room,
	// and rule clocks rebased after a clock step.
	RuleDropped      uint64
	RuleEvicted      uint64
	RuleClockRebased uint64
	RuleCapacity     bool

	// RuleFailure is true while rule panics or invalid rule findings are
	// rising (with hysteresis). FindingsWhileFull counts findings committed
	// on their own while storage was full.
	RuleFailure       bool
	FindingsWhileFull uint64

	// Storage is the store's maintenance state (integrity check and
	// size-based retention); zero when the store does not report it.
	Storage store.MaintStatus

	// FindingsCoalesced counts findings the store folded into an open
	// incident as repeats (counted on the incident, no finding row).
	FindingsCoalesced uint64
	// HeldBatches and HeldBytes are batches (and their memory) the writer
	// holds while storage is full, to commit after the batch it retries.
	HeldBatches int
	HeldBytes   int64
	// RuleEvictedActive counts, of RuleEvicted, keys evicted while still
	// inside their rule's window (state a slow attack needed).
	RuleEvictedActive uint64
	// Rules is each rule's capacity view (at most maxRuleRows are shown).
	Rules []RuleStatus
}

// RuleStatus is one rule's capacity view, as engine.RuleStatus.
type RuleStatus struct {
	ID       string
	Revision uint16
	detect.RuleStats
}

// maxRuleRows bounds the per-rule rows shown and returned.
const maxRuleRows = 256

// ruleRow is one rule's capacity line on the dashboard.
type ruleRow struct {
	ID            string
	Revision      uint16
	Entries       int
	Capacity      int
	Dropped       uint64
	Evicted       uint64
	EvictedActive uint64
	ClockRebased  uint64
	Pressed       bool // dropped or evicted active keys: missed state
}

// ruleID keeps a rule id displayable (lower-case letters, digits, dot, dash and
// underscore, at most 64 bytes); anything else reads "unknown".
func ruleID(id string) string {
	if !validAction(id) {
		return "unknown"
	}
	return id
}

func ruleRows(rs []RuleStatus) []ruleRow {
	out := make([]ruleRow, 0, min(len(rs), maxRuleRows))
	for _, r := range rs[:min(len(rs), maxRuleRows)] {
		out = append(out, ruleRow{ID: ruleID(r.ID), Revision: r.Revision, Entries: max(r.Entries, 0), Capacity: max(r.Capacity, 0),
			Dropped: r.Dropped, Evicted: r.Evicted, EvictedActive: r.EvictedActive, ClockRebased: r.ClockRebased,
			Pressed: r.Dropped > 0 || r.EvictedActive > 0})
	}
	return out
}

// Hooks are callbacks into the running service. Each may be nil: the page
// then says the feature is not available in this build, never that it
// worked. Errors are shown as fixed text; their contents are only logged.
type Hooks struct {
	// SourcesChanged asks intake and the engine to reload source
	// configuration after a change was saved.
	SourcesChanged func(ctx context.Context) error
	// TestWebhook sends a fixed test notification to the configured
	// webhook.
	TestWebhook func(ctx context.Context) error
	// BackupNow writes a checked backup pair (database copy and sealed
	// settings copy; see BackupResult) and reports it. Older backups are
	// pruned only after a result with Checked set.
	BackupNow func(ctx context.Context) (BackupResult, error)
	// RawRetentionChanged applies the stored raw-line choice
	// (SettingRawRetain) to the running engine. The storage form calls it
	// after a save that changed the choice, or may have.
	RawRetentionChanged func(ctx context.Context) error
	// RawRetention reports whether the engine keeps raw lines for new
	// events now (the value in force, shown on the settings page).
	RawRetention func() bool
	// BackupRecord reports the outcome of the last "aegis backup" command
	// (store.ReadBackupRecord); found is false when there is none or it
	// cannot be read. The status and settings page show it beside the
	// server's own backups, so a backup made with the command does not read
	// as "never backed up".
	BackupRecord func() (r store.BackupRecord, found bool)
	// ResetNotifier discards the notifier's unreadable delivery position
	// and starts after everything stored (notify.Notifier.ResetCursor,
	// which audits it as notify.reset under actor). The settings page
	// offers it only while the notifier reports the position unreadable.
	ResetNotifier func(ctx context.Context, actor string) error
}

// About is static build information for the settings page and API.
type About struct {
	Version       string // e.g. "1.0.0"
	SQLiteVersion string // empty when unknown
}

// Setting keys the web layer writes (store.PutSetting). The serve command
// reads them: raw-line retention (at start, and through
// Hooks.RawRetentionChanged after each change) and the webhook target. The webhook secret
// lives in the vault (vault name "webhook.secret"), never here.
const (
	SettingRawRetain  = "raw.retain" // "1" keeps raw lines for new events; anything else does not
	SettingWebhookURL = "notify.url" // legacy plain-settings name; only read to find and blank an old value (the URL lives in the vault)
	VaultWebhookName  = "webhook.secret"
)

// engineView is the dashboard's view of the engine; Known false means no
// provider is connected (shown as unknown).
type engineView struct {
	Known     bool
	State     string
	Reason    string
	Healthy   bool
	Banner    string // fixed text shown whenever the state is not ok
	Queue     string
	Rate      string
	LastBatch string
	Latency   string
	EndToEnd  string
	Lost      uint64
	Errors    uint64
	Problems  []engineCount // nonzero problem counters, in a fixed order

	Backpressure  bool
	RuleFailure   bool
	LastError     string // last commit error class (vocab), "" when none
	Warmup        string // "" when no warm-up ran
	WarmupPartial bool
	Maint         maintView

	Coalesced uint64    // findings counted on an open incident as repeats
	Held      string    // "" when no batch is held; else "N batches (size)"
	Rules     []ruleRow // per-rule capacity
}

// maintView is the store maintenance part of the engine card.
type maintView struct {
	Known         bool
	Integrity     string // vocab
	IntegrityText string // plain words for a state that needs them, "" otherwise
	IntegrityBad  bool   // failed or could not run: writes refused
	Background    bool
	Policy        string // e.g. "prune at 90%, down to 80%"
	PolicyInvalid bool
	Runs          uint64
	Deleted       uint64
	LastOutcome   string // admin wording
	LastDeleted   int64  // events the last size run deleted
	LastRun       bool   // a size run reported (the zero values below are real)
	LastEarly     bool   // the last size run started early (measured growth)
	ProtectedOnly bool
	// Sizes as last read ("" until a reading or a size check): the quota
	// measure (pages in use, what the cap bounds) and its cap, and the
	// database and WAL files on disk.
	Quota    string
	FileSize string
	WALSize  string
	// Phase-7 retention state as of the last run that acted: evidence kept
	// by tier, and the recent floor (FloorWarn: the floor's events did not
	// fit their share of the cap, so the floor was shortened).
	ProtectedOld    int64
	ProtectedRecent int64
	FloorKnown      bool   // the store reported a floor
	Floor           string // the floor in force, words
	FloorWarn       bool
	FloorText       string // the warning, set with FloorWarn
	FloorSpan       string // store.SpaceRecentFloor in words
	FloorEvents     int64
	FloorBytes      string
	BytesPerEvent   string
	FloorSharePct   int
	// The global evidence bound as of the last run that evaluated it
	// (EvidenceKnown): incident evidence across all incidents, what the
	// share allows, whether it was over (Bound) and how much the bound has
	// released since start (ShareReleased). BudgetReleased is what the
	// per-incident evidence budget released since start, EvidenceReleased
	// the sum of both. RecentOnly: the last run found mostly events of the
	// last few minutes above the high mark.
	EvidenceKnown    bool
	EvidenceLinks    int64
	EvidenceBudget   int64
	EvidenceSharePct int
	EvidenceBound    bool
	EvidenceReleased uint64
	BudgetReleased   uint64
	ShareReleased    uint64
	RecentOnly       bool
}

// fmtSpan words a duration of whole seconds: "5 minutes", "2 minutes 30
// seconds", "45 seconds". Negative reads as 0 seconds.
func fmtSpan(d time.Duration) string {
	sec := int64(max(d, 0) / time.Second)
	m, s := sec/60, sec%60
	unit := func(n int64, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return strconv.FormatInt(n, 10) + " " + one + "s"
	}
	switch {
	case m == 0:
		return unit(s, "second")
	case s == 0:
		return unit(m, "minute")
	}
	return unit(m, "minute") + " " + unit(s, "second")
}

// floorWarning is the dashboard text for MaintStatus.SpaceFloorWarn.
func floorWarning(m store.MaintStatus) string {
	return "The size cap is too small for the current ingest rate: " + fmtSpan(store.SpaceRecentFloor) +
		" of events need about " + fmtBytes(max(m.SpaceFloorBytes, 0)) + " (over " + strconv.Itoa(m.SpaceFloorSharePct) +
		"% of the cap). Recent events are now kept for " + fmtSpan(m.SpaceFloor) + ". Raise the size cap."
}

// integrityText words the integrity states that need more than the word.
var integrityText = map[store.IntegrityState]string{
	store.IntegrityFailed:     "the check failed; writes are refused",
	store.IntegrityCheckError: "the check could not run; writes are refused",
	store.IntegrityUnverified: "the check was cancelled; it runs again at the next start",
}

// spaceOutcomeText words a size-retention run's outcome for the dashboard.
var spaceOutcomeText = map[store.SpaceOutcome]string{
	store.SpaceBelowHigh:     "below the high mark, nothing to do",
	store.SpaceReachedLow:    "deleted old events down to the low mark",
	store.SpaceExhausted:     "deleted every old event it could; below the high mark",
	store.SpaceProtectedOnly: "only incident evidence and recent events left; nothing more can be deleted",
	store.SpaceRefuseMode:    "at the high mark; refuse mode deletes nothing",
	store.SpaceInterrupted:   "interrupted; it runs again shortly",
	store.SpaceBusy:          "another run was in progress",
	store.SpaceNoProgress:    "deleting events did not lower the used size; it stopped early and tries again later",
	store.SpaceDeferred:      "at the high mark, but a backup or check holds a read snapshot; nothing deleted yet, it runs again shortly",
	store.SpaceForcedNoRoom:  "a batch did not fit; deleted every event it may delete, still no room. Raise the cap",
	store.SpaceRecentOnly:    "only events from the last few minutes left; the size cap is too small for the ingest rate. Raise the cap",
	store.SpaceOtherData:     "no events left to delete; incidents, findings and the audit log fill the cap. Raise the cap or resolve incidents",
}

// engineCount is one labelled engine counter for the dashboard.
type engineCount struct {
	Label string
	N     uint64
}

// Banner texts. A reason the engine reports that is not listed here (a
// newer engine) gets the generic text; the reason itself is shown only
// through vocab, never as received.
var engineReasonText = map[string]string{
	"storage full and retention cannot make room": "Storage is full: a batch of events did not fit, and size retention deleted every event it may delete without making room. New events are refused until the maximum database size is raised.",
	"storage full":                         "Storage is full. New events are refused until retention or an admin frees space, so events sent meanwhile are lost.",
	"commit outcome uncertain":             "The database did not confirm a write. The engine retries; new events wait in the queue meanwhile.",
	"batch rejected by storage":            "The database refused a batch. The engine retried it item by item; items it refused on their own are counted as quarantined.",
	"storage error":                        "The database is failing. The engine retries; new events wait in the queue and are refused once it is full.",
	"host clock outside the trusted range": "This host's clock is outside the trusted range (before 1971 or after 2200). New records are refused and rule ticks are skipped until the clock is right.",
	"intake backpressure":                  "Intake is under pressure: the engine's queue is nearly full or records were dropped recently. Detection keeps running, but dropped records are never seen by the rules. Check the dropped counts below and the load on this host.",
	"storage full of incident evidence":    "Storage is full and only incident evidence and the last few minutes of events are left, so size-based retention cannot free space. New events are refused and lost until an admin raises the size cap in Settings or resolves incidents so their evidence can expire.",
	"storage full of recent events":        "Storage is full of events from the last few minutes, so size-based retention cannot free space without deleting what the rules are still reading. The size cap is too small for this ingest rate: new events are refused and lost until an admin raises the size cap in Settings.",
	"rule capacity exceeded":               "A detection rule reached its memory limit and is dropping or evicting what it tracks. That rule may miss slow or spread-out activity until the load falls. Check the rule counters and consider fewer or quieter sources.",
	"host clock stepped back":              "This host's clock moved backwards. Rule windows were re-based to the new time, so activity around the step may be missed or found late. Check the host's time sync.",
	"storage integrity check failed":       "The database integrity check failed, so every write is refused to protect the evidence already stored. New events are lost meanwhile. Stop Security Goblin, check the disk and restore the latest good backup.",
	"rule failure":                         "A detection rule failed while processing events. Activity that rule watches may go undetected while this lasts. Check the service log for the rule and report the failure.",
}

var engineStateText = map[string]string{
	"starting": "The engine is starting: detection warms up from stored events. New findings may lag until it reports ok.",
	"stopped":  "The engine has stopped. Nothing new is detected until Security Goblin is restarted.",
}

const engineGenericText = "The detection engine reports a problem. Detection may be incomplete; check the service log."

// engineBanner returns the fixed banner text for a state that is not ok.
func engineBanner(state, reason string) string {
	if state == "ok" {
		return ""
	}
	if t, ok := engineReasonText[reason]; ok {
		return t
	}
	if t, ok := engineStateText[state]; ok && reason == "" {
		return t
	}
	return engineGenericText
}

func (s *Server) engineView() engineView {
	if s.status == nil {
		return engineView{}
	}
	st := s.status.EngineStatus()
	v := engineView{Known: true, State: vocab(st.State), Reason: vocab(st.Reason), Healthy: st.State == "ok",
		Lost: st.LostEvents, Errors: st.CommitErrors}
	v.Banner = engineBanner(st.State, st.Reason)
	v.Queue = itoa(st.QueueDepth) + " of " + itoa(st.QueueCapacity)
	if st.QueueBytesCapacity > 0 {
		v.Queue += " (" + fmtBytes(st.QueueBytes) + " of " + fmtBytes(st.QueueBytesCapacity) + ")"
	}
	v.Rate = fmtRate(st.EventsPerSecond)
	v.LastBatch = fmtTime(st.LastBatchAt)
	if st.LastBatchLatency > 0 {
		v.Latency = st.LastBatchLatency.Round(time.Microsecond).String()
	}
	if st.EndToEndLatency > 0 {
		v.EndToEnd = st.EndToEndLatency.Round(time.Microsecond).String()
	}
	for _, c := range []engineCount{
		{"Rejected batches (retried item by item)", st.RejectedBatches},
		{"Quarantined events (refused by the database)", st.QuarantinedEvents},
		{"Quarantined findings", st.QuarantinedFindings},
		{"Evidence references lost", st.LostEvidenceRefs},
		{"Records refused: host clock out of range", st.ClockRejected},
		{"Rule state saves failed", st.StateSaveFailures},
		{"Rule state too large to save", st.StateTooLarge},
		{"Source counters discarded", st.CountersDiscarded},
		{"Records dropped at intake since start", st.IntakeDropped},
		{"Records dropped at intake recently (about a minute)", st.IntakeDroppedRecent},
		{"Records refused: storage full", st.RefusedWhileFull},
		{"Counter updates stored while storage was full", st.CountersWhileFull},
		{"Rule panics", st.RulePanics},
		{"Rule findings refused as invalid", st.InvalidFindings},
		{"Records refused: queue memory limit", st.RefusedBytes},
		{"Records held back by a file tailer and retried", st.IntakeDeferred},
		{"Host clock steps backwards", st.ClockSteps},
		{"Rule state saves skipped: clock in doubt", st.StateSavesSkipped},
		{"Parser panics", st.ParserPanics},
		{"Commits with uncertain outcome", st.UncertainCommits},
		{"Findings lost", st.LostFindings},
		{"Events lost: storage full at stop", st.LostAtStopFull},
		{"Findings lost: storage full at stop", st.LostFindingsAtStopFull},
		{"Rule state dropped (capacity)", st.RuleDropped},
		{"Rule state evicted (capacity)", st.RuleEvicted},
		{"Rule state evicted while still in its window (capacity)", st.RuleEvictedActive},
		{"Rule windows re-based after a clock step", st.RuleClockRebased},
		{"Findings stored on their own while storage was full", st.FindingsWhileFull},
	} {
		if c.N > 0 {
			v.Problems = append(v.Problems, c)
		}
	}
	v.Backpressure = st.Backpressure
	v.RuleFailure = st.RuleFailure
	v.LastError = vocab(st.LastCommitError)
	if st.WarmupDuration > 0 || st.WarmupEvents > 0 || st.WarmupTruncated {
		v.Warmup = itoa(max(st.WarmupEvents, 0)) + " events in " + st.WarmupDuration.Round(time.Millisecond).String()
		v.WarmupPartial = st.WarmupTruncated
	}
	v.Maint = maintViewOf(st.Storage)
	v.Coalesced = st.FindingsCoalesced
	if st.HeldBatches > 0 {
		v.Held = itoa(st.HeldBatches) + " batches (" + fmtBytes(max(st.HeldBytes, 0)) + ")"
	}
	v.Rules = ruleRows(st.Rules)
	return v
}

func maintViewOf(m store.MaintStatus) maintView {
	if m.Integrity == "" && m.SizeMode == "" {
		return maintView{}
	}
	v := maintView{Known: true, Integrity: vocab(string(m.Integrity)), IntegrityText: integrityText[m.Integrity],
		IntegrityBad: m.Integrity == store.IntegrityFailed || m.Integrity == store.IntegrityCheckError,
		Background:   m.IntegrityBackground, PolicyInvalid: m.SizePolicyInvalid, Runs: m.SpaceRuns, Deleted: m.SpaceEventsDeleted,
		ProtectedOnly: m.SpaceProtectedOnly}
	if v.Integrity == "" {
		v.Integrity = "unknown"
	}
	switch m.SizeMode {
	case store.SizePrune:
		v.Policy = "prune at " + strconv.Itoa(m.SizeHighPct) + "% of the cap, down to " + strconv.Itoa(m.SizeLowPct) + "%"
	case store.SizeRefuse:
		v.Policy = "refuse new events at the cap (nothing is deleted for size)"
	default:
		v.Policy = "unknown"
	}
	if m.SpaceLastOutcome != "" {
		if t, ok := spaceOutcomeText[m.SpaceLastOutcome]; ok {
			v.LastOutcome = t
		} else {
			v.LastOutcome = vocab(string(m.SpaceLastOutcome))
		}
	}
	if !m.SpaceLastRun.IsZero() {
		v.LastRun, v.LastDeleted, v.LastEarly = true, max(m.SpaceLastDeleted, 0), m.SpaceLastEarly
	}
	// The sizes are read again by the store when a status is built (at
	// most every few seconds), so they show the approach to the cap
	// between size runs.
	if !m.SpaceLastRun.IsZero() || !m.SpaceSizesAt.IsZero() {
		v.Quota = fmtBytes(max(m.SpaceUsedBytes, 0))
		if m.SpaceMaxBytes > 0 {
			v.Quota += " of " + fmtBytes(m.SpaceMaxBytes)
		} else {
			v.Quota += " (no cap)"
		}
		v.FileSize, v.WALSize = fmtBytes(max(m.SpaceFileBytes, 0)), fmtBytes(max(m.SpaceWALBytes, 0))
	}
	v.ProtectedOld, v.ProtectedRecent = max(m.SpaceProtectedOld, 0), max(m.SpaceProtectedRecent, 0)
	if m.SpaceFloor > 0 || m.SpaceFloorWarn {
		v.FloorKnown, v.Floor, v.FloorSharePct = true, fmtSpan(m.SpaceFloor), m.SpaceFloorSharePct
		v.FloorSpan = fmtSpan(store.SpaceRecentFloor)
		v.FloorEvents, v.FloorBytes = max(m.SpaceFloorEvents, 0), fmtBytes(max(m.SpaceFloorBytes, 0))
		if m.SpaceBytesPerEvent > 0 {
			v.BytesPerEvent = fmtBytes(m.SpaceBytesPerEvent)
		}
	}
	if m.SpaceFloorWarn {
		v.FloorWarn, v.FloorText = true, floorWarning(m)
	}
	if m.SpaceEvidenceSharePct > 0 {
		v.EvidenceKnown, v.EvidenceSharePct, v.EvidenceBound = true, m.SpaceEvidenceSharePct, m.SpaceEvidenceBound
		v.EvidenceLinks, v.EvidenceBudget = max(m.SpaceEvidenceLinks, 0), max(m.SpaceEvidenceBudget, 0)
	}
	v.EvidenceReleased, v.BudgetReleased, v.ShareReleased = m.EvidenceReleased(), m.BudgetEvidenceReleased, m.SpaceEvidenceReleased
	v.RecentOnly = m.SpaceRecentOnly
	return v
}

// vocab keeps a fixed-vocabulary word displayable: lower-case letters,
// digits, spaces and dashes, at most 64 bytes; anything else is "unknown".
func vocab(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > 64 {
		return "unknown"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == ' ' || c == '-' || c == '_') {
			return "unknown"
		}
	}
	return s
}
