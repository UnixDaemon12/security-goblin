package notify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/engine"
)

// Health event types as sent.
const (
	TypeHealthFull      = "health.full"
	TypeHealthDegraded  = "health.degraded"
	TypeHealthRecovered = "health.recovered"
)

// Health reason codes (the fixed vocabulary sent in health events). Engine
// reasons map to these by exact text; anything else is HealthOther.
const (
	HealthStorageFull         = "storage_full"
	HealthStorageFullEvidence = "storage_full_evidence_only"
	HealthStorageFullRecent   = "storage_full_recent"
	HealthStorageFullNoRoom   = "storage_full_no_room"
	HealthCommitUncertain     = "commit_uncertain"
	HealthBatchRejected       = "batch_rejected"
	HealthStorageError        = "storage_error"
	HealthClock               = "clock_out_of_range"
	HealthBackpressure        = "intake_backpressure"
	HealthIntegrity           = "integrity_failed"
	HealthRuleCapacity        = "rule_capacity"
	HealthClockStep           = "clock_stepped_back"
	HealthRuleFailure         = "rule_failure"
	HealthOther               = "other"
	HealthRecovered           = "recovered"
)

// healthOK is the announced state while nothing is wrong.
const healthOK = "ok"

// engineReasons maps the engine's fixed reason texts (engine.Reason*) to
// codes. A test checks every engine reason is listed.
var engineReasons = map[string]string{
	engine.ReasonStorageFull:         HealthStorageFull,
	engine.ReasonStorageFullEvidence: HealthStorageFullEvidence,
	engine.ReasonStorageFullRecent:   HealthStorageFullRecent,
	engine.ReasonStorageFullNoRoom:   HealthStorageFullNoRoom,
	engine.ReasonUncertain:           HealthCommitUncertain,
	engine.ReasonRejected:            HealthBatchRejected,
	engine.ReasonStorageError:        HealthStorageError,
	engine.ReasonClock:               HealthClock,
	engine.ReasonBackpressure:        HealthBackpressure,
	engine.ReasonIntegrity:           HealthIntegrity,
	engine.ReasonRuleCapacity:        HealthRuleCapacity,
	engine.ReasonClockStep:           HealthClockStep,
	engine.ReasonRuleFailure:         HealthRuleFailure,
}

// healthTexts are the only sentences a health event carries.
var healthTexts = map[string]string{
	HealthStorageFull:         "Storage is full: new events are refused.",
	HealthStorageFullEvidence: "Storage is full and only incident evidence and recent events are left: new events are refused until the cap is raised or incidents expire.",
	HealthStorageFullRecent:   "Storage is full of events from the last few minutes: the size cap is too small for the ingest rate.",
	HealthStorageFullNoRoom:   "Storage is full: retention cannot make room for new events; raise the size cap.",
	HealthCommitUncertain:     "A storage commit had an uncertain outcome.",
	HealthBatchRejected:       "Storage rejected a batch; its items are retried one by one.",
	HealthStorageError:        "Storage errors are occurring.",
	HealthClock:               "The host clock is outside the trusted range: records are refused.",
	HealthBackpressure:        "Intake is near capacity or dropping records.",
	HealthIntegrity:           "The storage integrity check failed: writes are refused.",
	HealthRuleCapacity:        "A detection rule is at capacity and stopped tracking some activity.",
	HealthClockStep:           "The host clock stepped backwards: rule state is not saved until it settles.",
	HealthRuleFailure:         "A detection rule is failing: activity it watches may go undetected.",
	HealthOther:               "The engine reports a degraded state.",
	HealthRecovered:           "The engine is healthy again.",
}

func healthCode(reason string) string {
	if c, ok := engineReasons[reason]; ok {
		return c
	}
	return HealthOther
}

// healthState is the health announcer's state (guarded by Notifier.tickMu).
type healthState struct {
	announced string               // "ok", "full:<code>" or "degraded:<code>"
	last      map[string]time.Time // per sent reason ("full:<code>", ..., "recovered"): last delivery
	nonce     string               // per process: delivery ids of different runs never collide
	seq       int64                // health events delivered by this process
	tries     int
	next      time.Time // retry not before
}

func newHealthState() healthState {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return healthState{announced: healthOK, last: map[string]time.Time{}, nonce: hex.EncodeToString(b[:])}
}

// healthTick announces a change of the engine's state (see the package
// documentation). A failed delivery is retried with backoff on later ticks;
// it never blocks incident delivery and never moves the incident cursor.
func (n *Notifier) healthTick(ctx context.Context, t target, now time.Time) {
	if n.health == nil {
		return
	}
	state, reason := n.health.HealthState()
	var key, level, code string
	switch state {
	case "ok":
		key, code = healthOK, HealthRecovered
	case "full", "degraded":
		level, code = state, healthCode(reason)
		key = state + ":" + code
	default:
		return // starting, stopped: no change to announce
	}
	h := &n.h
	if key == h.announced {
		h.tries, h.next = 0, time.Time{}
		return
	}
	sent := key // the per-reason limit's key
	if key == healthOK {
		sent = HealthRecovered
	}
	if last, ok := h.last[sent]; ok && now.Sub(last) < HealthEvery {
		return // held back; sent later if the state still holds
	}
	if now.Before(h.next) || !n.take(now) {
		return
	}
	m, err := renderHealth(t.format, level, code, now)
	if err != nil {
		return
	}
	err = n.post(ctx, t, m, deliveryID(n.st.Lineage(), "health", h.nonce, itoa(h.seq+1), key))
	n.recordResult(err, now)
	if err != nil {
		h.tries = min(h.tries+1, 1_000_000)
		h.next = now.Add(backoff(h.tries))
		return
	}
	h.announced, h.last[sent], h.seq, h.tries, h.next = key, now, h.seq+1, 0, time.Time{}
	n.mu.Lock()
	n.stat.HealthSent++
	n.stat.Health = key
	n.mu.Unlock()
}

type healthDoc struct {
	State  string `json:"state"`  // "full", "degraded" or "ok"
	Reason string `json:"reason"` // fixed code
	Text   string `json:"text"`   // fixed sentence for the code
}

func renderHealth(f Format, level, code string, sent time.Time) (message, error) {
	typ, title, prio, tags := TypeHealthRecovered, "Security Goblin: healthy again", 3, "white_check_mark"
	state := healthOK
	switch level {
	case "full":
		typ, title, prio, tags, state = TypeHealthFull, "Security Goblin: storage full", 5, "rotating_light", "full"
	case "degraded":
		typ, title, prio, tags, state = TypeHealthDegraded, "Security Goblin: degraded", 4, "warning", "degraded"
		if code == HealthIntegrity {
			prio, tags = 5, "rotating_light"
		}
	}
	text := healthTexts[code]
	if f == FormatNtfy {
		return message{Type: typ, Body: []byte(text), ContentType: "text/plain; charset=utf-8", Title: title, Priority: prio, Tags: tags}, nil
	}
	body, err := json.Marshal(document{API: "v1", Type: typ, Health: &healthDoc{State: state, Reason: code, Text: text}, SentAt: ts(sent)})
	if err != nil {
		return message{}, err
	}
	return message{Type: typ, Body: body, ContentType: "application/json"}, nil
}

// HealthCode returns the fixed health reason code for an engine reason text
// (HealthOther for anything that is not an engine.Reason* constant).
func HealthCode(reason string) string { return healthCode(reason) }
