package pipeline

import (
	"errors"
	"time"
)

const Window = 5 * time.Minute
const Threshold = 5
const MaxBuckets = 1024
const MaxSeen = 8192

var ErrCapacity = errors.New("detection capacity exceeded")
var ErrClock = errors.New("invalid receipt clock")

type Finding struct {
	Code     string            `json:"code"`
	Severity string            `json:"severity"`
	Count    int               `json:"count"`
	Evidence [Threshold]string `json:"evidence"`
	Source   string            `json:"source"`
	Subject  string            `json:"subject"`
}
type key struct{ source, subject string }
type replayKey struct{ source, id string }
type bucket struct {
	start time.Time
	ids   [Threshold]string
	count int
}

// Detector has fixed cardinality limits and starts no goroutines. Use one owner
// goroutine; concurrent callers must serialize externally. Windows use trusted
// receipt time, never attacker-selected timestamps. Reset starts new history.
type Detector struct {
	buckets    map[key]bucket
	seen       map[replayKey]time.Time
	last       time.Time
	nextExpiry time.Time
	hasExpiry  bool
}

func New() *Detector {
	return &Detector{buckets: make(map[key]bucket), seen: make(map[replayKey]time.Time)}
}

// Observe accepts source identity from the trusted collector, not event fields.
// It emits at most once per subject/source fixed window. This rule detects a
// burst of failures, not a verified attack or a rolling-window guarantee.
// Disposition is explicit processing status, not threat confidence.
type Disposition uint8

const (
	Unprocessed Disposition = iota // Not processed: preflight or operational refusal; inspect the error.
	Accepted
	Duplicate
	Rejected
	Dropped
)

type Result struct {
	Disposition Disposition
	Finding     *Finding
}

func (d *Detector) Observe(source string, e Event, now time.Time) (*Finding, error) {
	r, err := d.ObserveResult(source, e, now)
	return r.Finding, err
}

// ObserveResult distinguishes accepted nonfindings from replay and loss.
// A disposition does not acknowledge durable storage or output delivery.
func (d *Detector) ObserveResult(source string, e Event, now time.Time) (Result, error) {
	if now.IsZero() || (!d.last.IsZero() && now.Before(d.last)) {
		return Result{Disposition: Unprocessed}, ErrClock
	}
	if !validID(source) || !validID(e.ID) || !validID(e.Subject) || e.Kind != "auth.failure" || e.Observed.IsZero() || e.Observed.After(now.Add(time.Minute)) || e.Observed.Before(now.Add(-Window)) {
		return Result{Disposition: Rejected}, ErrEvent
	}
	d.last = now
	// Skip bounded map walks until the earliest retained entry can expire.
	// At a deadline, recompute the earliest remaining expiry during cleanup.
	if d.hasExpiry && !now.Before(d.nextExpiry) {
		d.hasExpiry = false
		for k, b := range d.buckets {
			expires := b.start.Add(Window)
			if !now.Before(expires) {
				delete(d.buckets, k)
			} else {
				d.keepExpiry(expires)
			}
		}
		for k, expires := range d.seen {
			if !now.Before(expires) {
				delete(d.seen, k)
			} else {
				d.keepExpiry(expires)
			}
		}
	}
	rk := replayKey{source, e.ID}
	if _, ok := d.seen[rk]; ok {
		return Result{Disposition: Duplicate}, nil
	}
	k := key{source, e.Subject}
	b, ok := d.buckets[k]
	if (!ok && len(d.buckets) >= MaxBuckets) || len(d.seen) >= MaxSeen {
		return Result{Disposition: Dropped}, ErrCapacity
	}
	d.seen[rk] = now.Add(Window)
	d.keepExpiry(now.Add(Window))
	if !ok {
		b.start = now
	}
	if b.count == Threshold {
		return Result{Disposition: Accepted}, nil
	}
	b.ids[b.count] = e.ID
	b.count++
	d.buckets[k] = b
	if b.count != Threshold {
		return Result{Disposition: Accepted}, nil
	}
	return Result{Disposition: Accepted, Finding: &Finding{Code: "auth.failure_burst", Severity: "warn", Count: b.count, Evidence: b.ids, Source: source, Subject: e.Subject}}, nil
}

func (d *Detector) keepExpiry(at time.Time) {
	if !d.hasExpiry || at.Before(d.nextExpiry) {
		d.hasExpiry = true
		d.nextExpiry = at
	}
}
