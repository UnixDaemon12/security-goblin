// Package health records bounded collector visibility, not threat absence.
// It does not start collectors, connect to targets, or accept network traffic.
package health

import (
	"errors"
	"math"
	"sort"
	"time"
)

const MaxSources = 64
const StaleAfter = 2 * time.Minute

var ErrSource = errors.New("invalid or unregistered source")
var ErrCapacity = errors.New("source capacity reached")
var ErrClock = errors.New("invalid trusted clock")
var ErrOutcome = errors.New("invalid processing outcome")

type Outcome uint8

const (
	Accepted Outcome = iota + 1
	Duplicate
	Rejected
	Dropped
)

type Counts struct {
	Accepted  uint64 `json:"accepted"`
	Duplicate uint64 `json:"duplicate"`
	Rejected  uint64 `json:"rejected"`
	Dropped   uint64 `json:"dropped"`
	Saturated bool   `json:"saturated"`
}

// View intentionally has no hostnames, credentials, endpoints or log text.
// Counts are process-lifetime totals; restarting loses them. Any rejection or
// drop is a coverage gap until explicit replacement with durable accounting.
type View struct {
	Coverage      string    `json:"coverage"` // Unknown until a verified collector coverage contract exists.
	Source        string    `json:"source"`
	State         string    `json:"state"`
	KnownGap      bool      `json:"known_gap"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
	Counts        Counts    `json:"counts"`
}
type source struct {
	heartbeat time.Time
	counts    Counts
}

// Tracker requires a single owner or external serialization. Heartbeat and
// Record times must come from a trusted collector clock, never event payloads.
type Tracker struct {
	sources map[string]source
	last    time.Time
}

func New() *Tracker { return &Tracker{sources: make(map[string]source)} }

func validID(id string) bool {
	if len(id) < 1 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// Register is an explicit trusted configuration action, never automatic on input.
func (t *Tracker) Register(id string) error {
	if !validID(id) {
		return ErrSource
	}
	if _, ok := t.sources[id]; ok {
		return nil
	}
	if len(t.sources) >= MaxSources {
		return ErrCapacity
	}
	t.sources[id] = source{}
	return nil
}
func (t *Tracker) check(id string, now time.Time) (source, error) {
	s, ok := t.sources[id]
	if !ok {
		return source{}, ErrSource
	}
	if now.IsZero() || (!t.last.IsZero() && now.Before(t.last)) {
		return source{}, ErrClock
	}
	return s, nil
}

// Heartbeat reports only collector liveness, not whether its source has full
// visibility. Neither Record nor an attacker-supplied log refreshes this time.
func (t *Tracker) Heartbeat(id string, now time.Time) error {
	s, err := t.check(id, now)
	if err != nil {
		return err
	}
	s.heartbeat = now
	t.last = now
	t.sources[id] = s
	return nil
}
func increment(n *uint64, saturated *bool) {
	if *n == math.MaxUint64 {
		*saturated = true
		return
	}
	*n++
}
func (t *Tracker) Record(id string, outcome Outcome, now time.Time) error {
	s, err := t.check(id, now)
	if err != nil {
		return err
	}
	switch outcome {
	case Accepted:
		increment(&s.counts.Accepted, &s.counts.Saturated)
	case Duplicate:
		increment(&s.counts.Duplicate, &s.counts.Saturated)
	case Rejected:
		increment(&s.counts.Rejected, &s.counts.Saturated)
	case Dropped:
		increment(&s.counts.Dropped, &s.counts.Saturated)
	default:
		return ErrOutcome
	}
	t.last = now
	t.sources[id] = s
	return nil
}

// Snapshot is sorted, detached from internal state and uses the same trusted
// clock as updates. Fresh liveness is "connected", never "safe" or "healthy".
func (t *Tracker) Snapshot(now time.Time) ([]View, error) {
	if now.IsZero() || (!t.last.IsZero() && now.Before(t.last)) {
		return nil, ErrClock
	}
	out := make([]View, 0, len(t.sources))
	for id, s := range t.sources {
		state := "not_connected"
		if !s.heartbeat.IsZero() {
			state = "connected"
			if !now.Before(s.heartbeat.Add(StaleAfter)) {
				state = "stale"
			}
		}
		out = append(out, View{Coverage: "unknown", Source: id, State: state, KnownGap: state != "connected" || s.counts.Rejected > 0 || s.counts.Dropped > 0 || s.counts.Saturated, LastHeartbeat: s.heartbeat, Counts: s.counts})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	// Observations advance the same trusted-clock watermark as writes.
	// Otherwise a later backward snapshot could make a stale source look live.
	t.last = now
	return out, nil
}

// Validate checks registration and trusted time without mutation. The caller
// must serialize Validate and the ensuing operation with all tracker access.
func (t *Tracker) Validate(id string, now time.Time) error { _, err := t.check(id, now); return err }
