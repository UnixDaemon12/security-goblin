// Package detect defines detection rules and the findings they emit.
//
// Rules see accepted, stored-or-storing normalized events in receipt order and
// keep bounded in-memory state. Windows use event.Received (trusted), never
// event.Observed. State is not persisted: on restart the engine is warmed by
// replaying the last MaxWindow of stored events (Warm=true suppresses
// emission for findings already recorded). A finding is an observation that
// a pattern matched, never proof of compromise.
package detect

import (
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// MaxWindow bounds how far back any rule looks, and so how much is replayed at startup.
const MaxWindow = time.Hour

// MaxEvidence bounds evidence references per finding.
const MaxEvidence = 16

type Severity uint8

const (
	SevInfo Severity = iota + 1
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

func (s Severity) String() string {
	return [...]string{"unknown", "info", "low", "medium", "high", "critical"}[min(int(s), 5)]
}

// Confidence is how sure the rule is that the pattern means what its title
// says. It is independent of severity.
type Confidence uint8

const (
	ConfLow Confidence = iota + 1
	ConfMedium
	ConfHigh
)

func (c Confidence) String() string {
	return [...]string{"unknown", "low", "medium", "high"}[min(int(c), 3)]
}

// EventRef identifies stored evidence.
type EventRef struct {
	Source        string
	SourceEventID string
}

// Finding is one rule match. GroupKey decides which incident it joins: the
// store appends a finding to an open incident with the same RuleID+GroupKey,
// otherwise it opens a new incident. GroupKey must not contain secrets; it may
// contain subject names and addresses (it is stored, not exported).
type Finding struct {
	RuleID     string // e.g. "auth.failure_burst"; event.ValidID
	Revision   uint16 // rule logic revision
	Severity   Severity
	Confidence Confidence
	GroupKey   string    // <= 256 bytes
	Title      string    // fixed template text chosen by the rule, no log content
	At         time.Time // trusted time of the matching event
	Source     string    // source of the triggering event ("" if multi-source)
	Subject    string    // may be empty
	RemoteAddr string    // may be empty; textual netip.Addr
	Count      int       // events that contributed in the window
	Evidence   []EventRef
}

// Rule is a stateful, bounded detector. Implementations are used by one
// goroutine (the engine) and need no locking.
type Rule interface {
	ID() string
	Revision() uint16
	Describe() string // one plain sentence for the UI
	// Observe processes one event. It may return findings. now == e.Received.
	Observe(e *event.Event) []Finding
	// Tick lets time-based rules (e.g. sensor loss) fire without events and
	// lets rules expire state. Called at least once a minute with trusted time.
	Tick(now time.Time) []Finding
	// Stats reports current state size for the capacity view.
	Stats() RuleStats
}

type RuleStats struct {
	Entries  int    // tracked keys
	Capacity int    // hard cap
	Dropped  uint64 // a new key was refused at capacity (blind spot, never silent)
	// Evicted counts keys forgotten to admit a new one at capacity (least
	// recently seen, below every threshold first). Partial counts are lost,
	// so a high rate means the rule is under pressure.
	Evicted uint64
	// EvictedActive counts, of Evicted, keys last seen inside the rule's
	// window: state the rule could still have needed (a slow attack spread
	// over the window, recycled by junk keys). The engine treats a rise as
	// rule capacity degradation, like Dropped. Rules whose evicted keys
	// lose nothing (the rate limiters report pending events before
	// evicting) do not count it.
	EvictedActive uint64
	// ClockRebased counts Ticks that found the rule's clock far in the future
	// and moved it back, dropping window state stamped after the Tick.
	ClockRebased uint64
}

// SourceView is what time-based rules may know about sources. Supplied by
// the engine from source health; it is never parsed from logs.
type SourceView struct {
	ID            string
	ExpectedEvery time.Duration // 0 = no expectation, no sensor-loss rule
	LastReceived  time.Time     // zero = never
	Enabled       bool
}

// SourceAware rules receive the current source view before each Tick.
type SourceAware interface {
	SetSources([]SourceView)
}
