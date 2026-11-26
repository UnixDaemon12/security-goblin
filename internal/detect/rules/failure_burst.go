package rules

import (
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// auth.failure_burst parameters.
const (
	FailureBurstID        = "auth.failure_burst"
	FailureBurstThreshold = 5
	FailureBurstWindow    = 5 * time.Minute
	FailureBurstCooldown  = 15 * time.Minute
	FailureBurstCapacity  = 4096
	// FailureBurstRevision 3: keys below the threshold are evicted (least
	// recently seen first) instead of refusing new keys at capacity, and a
	// far-future clock is rebased on Tick.
	FailureBurstRevision = 3
)

// FailureBurst fires when one (source, subject) has at least
// FailureBurstThreshold failed sign-ins within FailureBurstWindow, then at
// most once per FailureBurstCooldown while failures continue.
//
// A failure carrying Attr repeat=N (rsyslog repeat reduction) counts as N
// failures, at most MaxRepeatWeight.
//
// Capacity: when FailureBurstCapacity keys are tracked, the least recently
// seen key below the threshold is forgotten to admit a new one (see keyMap),
// so junk below the threshold cannot blind the rule.
//
// Not guaranteed: failures without a subject are not tracked; Count is the
// failures since the previous finding for the key in a chain whose gaps are
// at most one window, not an exact window total. A key evicted under
// pressure loses its partial count (RuleStats.Evicted).
type FailureBurst struct {
	clk clock
	t   burstTracker[pairKey]
}

func NewFailureBurst() *FailureBurst {
	return &FailureBurst{t: newBurstTracker[pairKey](burstConfig{
		threshold: FailureBurstThreshold, window: FailureBurstWindow,
		cooldown: FailureBurstCooldown, capacity: FailureBurstCapacity,
	})}
}

func (r *FailureBurst) ID() string       { return FailureBurstID }
func (r *FailureBurst) Revision() uint16 { return FailureBurstRevision }
func (r *FailureBurst) Describe() string {
	return "Five or more failed sign-ins for the same account on one source within five minutes."
}

func (r *FailureBurst) Observe(e *event.Event) []detect.Finding {
	if e.Kind != event.AuthAttempt || e.Outcome != event.OutcomeFailure || e.Subject == "" {
		return nil
	}
	now := r.clk.at(e.Received)
	st, fire := r.t.observeN(pairKey{e.Source, e.Subject}, e, now, weight(e))
	if !fire {
		return nil
	}
	f := detect.Finding{
		RuleID: FailureBurstID, Revision: FailureBurstRevision, Severity: detect.SevMedium, Confidence: detect.ConfMedium,
		GroupKey: groupKey(e.Source, e.Subject), Title: "Repeated failed sign-ins for one account",
		At: now, Source: e.Source, Subject: e.Subject, RemoteAddr: addrText(e.RemoteAddr),
		Count: st.count, Evidence: st.ev.list(),
	}
	st.consume()
	return []detect.Finding{f}
}

func (r *FailureBurst) Tick(now time.Time) []detect.Finding {
	r.t.tick(&r.clk, now)
	return nil
}

func (r *FailureBurst) Stats() detect.RuleStats { return r.t.stats(&r.clk, FailureBurstCapacity) }
