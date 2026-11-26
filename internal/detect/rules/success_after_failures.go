package rules

import (
	"net/netip"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// auth.success_after_failures parameters.
const (
	SuccessAfterFailuresID        = "auth.success_after_failures"
	SuccessAfterFailuresThreshold = 5
	SuccessAfterFailuresWindow    = 15 * time.Minute
	SuccessAfterFailuresCapacity  = 4096 // per map (subjects, addresses)
	// SuccessAfterFailuresRevision 3: keys below the threshold are evicted
	// at capacity instead of refusing new keys; clock rebase on Tick.
	SuccessAfterFailuresRevision = 3
)

type failHist struct {
	times tsRing
	last  time.Time
	count int
	ev    evidence
}

// SuccessAfterFailures fires when a successful sign-in follows at least
// SuccessAfterFailuresThreshold failures within SuccessAfterFailuresWindow
// for the same (source, subject) or the same remote address. The failure
// history that triggered a finding is cleared, so another finding needs new
// failures.
//
// A failure carrying Attr repeat=N (rsyslog repeat reduction) counts as N
// failures, at most MaxRepeatWeight.
//
// Capacity: each map holds SuccessAfterFailuresCapacity keys. When a map is
// full the least recently seen key below the threshold is forgotten to admit
// a new one (see keyMap; RuleStats.Evicted), so junk failures cannot blind
// the rule. Keys that qualify (threshold reached) are kept, because
// forgetting one would miss the success that follows: only a source holding
// less than its fair share may take one, from the largest source over its
// share. A new key that finds no room is counted in RuleStats.Dropped.
//
// Not guaranteed: a user who mistyped a password five times and then got it
// right matches too; the title says "possible". Subjects are per source.
type SuccessAfterFailures struct {
	clk       clock
	subj      keyMap[pairKey, *failHist]
	addr      keyMap[netip.Addr, *failHist]
	lastSweep time.Time
}

func NewSuccessAfterFailures() *SuccessAfterFailures {
	r := &SuccessAfterFailures{
		subj: newKeyMap[pairKey, *failHist](SuccessAfterFailuresCapacity, false),
		addr: newKeyMap[netip.Addr, *failHist](SuccessAfterFailuresCapacity, false),
	}
	last := func(h *failHist) time.Time { return h.last }
	r.subj.lastSeen, r.subj.window = last, SuccessAfterFailuresWindow
	r.addr.lastSeen, r.addr.window = last, SuccessAfterFailuresWindow
	due := func(h *failHist) time.Time { return h.last.Add(SuccessAfterFailuresWindow + time.Nanosecond) }
	r.subj.enableExpiry(SuccessAfterFailuresWindow+time.Nanosecond, due)
	r.addr.enableExpiry(SuccessAfterFailuresWindow+time.Nanosecond, due)
	return r
}

func (r *SuccessAfterFailures) ID() string       { return SuccessAfterFailuresID }
func (r *SuccessAfterFailures) Revision() uint16 { return SuccessAfterFailuresRevision }
func (r *SuccessAfterFailures) Describe() string {
	return "A successful sign-in after five or more failures for the same account or address within fifteen minutes."
}

func recordFailure[K comparable](km *keyMap[K, *failHist], k K, e *event.Event, now time.Time) {
	nd := km.get(k)
	var h *failHist
	if nd == nil {
		h = &failHist{times: newTSRing(SuccessAfterFailuresThreshold)}
		if nd = km.insertAt(k, e.Source, h, now); nd == nil {
			return
		}
	} else {
		h = nd.val
		if now.Sub(h.last) > SuccessAfterFailuresWindow {
			h.times.reset()
			h.count = 0
			h.ev.reset()
		}
	}
	n := weight(e)
	for i := 0; i < n && i < SuccessAfterFailuresThreshold; i++ {
		h.times.push(now)
	}
	h.count += n
	h.ev.add(e)
	h.last = now
	km.touch(nd, qualifies(h, now))
}

func qualifies(h *failHist, now time.Time) bool {
	return h != nil && h.times.full() && now.Sub(h.times.oldest()) <= SuccessAfterFailuresWindow
}

func (r *SuccessAfterFailures) Observe(e *event.Event) []detect.Finding {
	if e.Kind != event.AuthAttempt || (e.Outcome != event.OutcomeFailure && e.Outcome != event.OutcomeSuccess) {
		return nil
	}
	now := r.clk.at(e.Received)
	hasSubj, hasAddr := e.Subject != "", e.RemoteAddr.IsValid()
	sk, ak := pairKey{e.Source, e.Subject}, addrKey(e.RemoteAddr)
	if e.Outcome == event.OutcomeFailure {
		newS, newA := hasSubj && r.subj.get(sk) == nil, hasAddr && r.addr.get(ak) == nil
		if ((newS && r.subj.full()) || (newA && r.addr.full())) &&
			(r.lastSweep.IsZero() || now.Sub(r.lastSweep) >= sweepEvery) {
			r.expire(now)
		}
		if hasSubj {
			recordFailure(&r.subj, sk, e, now)
		}
		if hasAddr {
			recordFailure(&r.addr, ak, e, now)
		}
		return nil
	}
	var ns *kmNode[pairKey, *failHist]
	var na *kmNode[netip.Addr, *failHist]
	var hs, ha *failHist
	if hasSubj {
		if ns = r.subj.get(sk); ns != nil {
			hs = ns.val
		}
	}
	if hasAddr {
		if na = r.addr.get(ak); na != nil {
			ha = na.val
		}
	}
	qs, qa := qualifies(hs, now), qualifies(ha, now)
	if !qs && !qa {
		return nil
	}
	h, gk := ha, addrText(e.RemoteAddr)
	if qs {
		h, gk = hs, groupKey(e.Source, e.Subject)
	}
	ev := h.ev
	ev.add(e)
	f := detect.Finding{
		RuleID: SuccessAfterFailuresID, Revision: SuccessAfterFailuresRevision, Severity: detect.SevHigh, Confidence: detect.ConfHigh,
		GroupKey: gk, Title: "Successful sign-in after repeated failures (possible compromised account)",
		At: now, Source: e.Source, Subject: e.Subject, RemoteAddr: addrText(e.RemoteAddr),
		Count: h.count + 1, Evidence: ev.list(),
	}
	if qs {
		r.subj.remove(ns)
	}
	if qa {
		r.addr.remove(na)
	}
	return []detect.Finding{f}
}

// expire drops keys whose last failure is more than the window ago,
// visiting only keys whose recorded deadline has passed.
func (r *SuccessAfterFailures) expire(now time.Time) {
	r.lastSweep = now
	expireFailHist(&r.subj, now)
	expireFailHist(&r.addr, now)
}

func expireFailHist[K comparable](km *keyMap[K, *failHist], now time.Time) {
	km.expireDue(now, func(nd *kmNode[K, *failHist]) (time.Time, bool) {
		if last := nd.val.last; now.Sub(last) <= SuccessAfterFailuresWindow {
			return last.Add(SuccessAfterFailuresWindow + time.Nanosecond), true
		}
		km.remove(nd)
		return time.Time{}, false
	})
}

func (r *SuccessAfterFailures) Tick(t time.Time) []detect.Finding {
	now, rebased := r.clk.tick(t)
	if rebased {
		future := func(h *failHist) bool { return h.last.After(now) }
		r.subj.dropFuture(future)
		r.addr.dropFuture(future)
		r.lastSweep = time.Time{}
	}
	r.expire(now)
	return nil
}

func (r *SuccessAfterFailures) Stats() detect.RuleStats {
	return detect.RuleStats{Entries: r.subj.len() + r.addr.len(), Capacity: 2 * SuccessAfterFailuresCapacity,
		Dropped: r.subj.dropped + r.addr.dropped, Evicted: r.subj.evicted + r.addr.evicted,
		EvictedActive: r.subj.evictedActive + r.addr.evictedActive, ClockRebased: r.clk.rebased}
}
