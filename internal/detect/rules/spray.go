package rules

import (
	"net/netip"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// auth.spray parameters.
const (
	SprayID              = "auth.spray"
	SpraySubjects        = 4 // distinct subjects needed
	SprayWindow          = 10 * time.Minute
	SprayCooldown        = 10 * time.Minute
	SprayCapacity        = 4096 // tracked remote addresses
	SpraySubjectCapacity = 64   // tracked subjects per address
	// SprayRevision 3: eviction below threshold at capacity and clock rebase.
	SprayRevision = 3
)

type sprayState struct {
	subjects map[string]time.Time // subject -> last failure
	last     time.Time
	lastEmit time.Time
	emitted  bool
	count    int
	ev       evidence
	src      string
	mixed    bool // failures came from more than one source
}

// Spray fires when one remote address fails sign-ins against at least
// SpraySubjects distinct accounts within SprayWindow, across all sources, at
// most once per SprayCooldown.
//
// Count weights a failure carrying Attr repeat=N as N (at most
// MaxRepeatWeight); distinct subjects are unaffected by repeats.
//
// Not guaranteed: subjects are compared as logged (case-sensitive, not
// per-host); shared NAT addresses can look like spraying. Once an address
// tracks SpraySubjectCapacity live subjects, further new subjects are not
// remembered (the address is already far above the threshold), but its
// failures are still counted. At SprayCapacity tracked addresses the least
// recently seen address below the threshold is forgotten to admit a new one
// (see keyMap; RuleStats.Evicted), so rotating junk addresses cannot blind
// the rule; an evicted address loses its partial subject set.
type Spray struct {
	clk       clock
	km        keyMap[netip.Addr, *sprayState]
	lastSweep time.Time
}

func NewSpray() *Spray {
	km := newKeyMap[netip.Addr, *sprayState](SprayCapacity, true)
	km.lastSeen, km.window = func(s *sprayState) time.Time { return s.last }, SprayWindow
	km.enableExpiry(SprayWindow+time.Nanosecond, func(s *sprayState) time.Time { return s.last.Add(SprayWindow + time.Nanosecond) })
	return &Spray{km: km}
}

func (r *Spray) ID() string       { return SprayID }
func (r *Spray) Revision() uint16 { return SprayRevision }
func (r *Spray) Describe() string {
	return "One address failed sign-ins against four or more different accounts within ten minutes."
}

func (r *Spray) Observe(e *event.Event) []detect.Finding {
	if e.Kind != event.AuthAttempt || e.Outcome != event.OutcomeFailure || e.Subject == "" || !e.RemoteAddr.IsValid() {
		return nil
	}
	now := r.clk.at(e.Received)
	a := addrKey(e.RemoteAddr)
	nd := r.km.get(a)
	var st *sprayState
	if nd == nil {
		if r.km.full() && (r.lastSweep.IsZero() || now.Sub(r.lastSweep) >= sweepEvery) {
			r.expire(now)
		}
		st = &sprayState{subjects: make(map[string]time.Time, SpraySubjects), src: e.Source}
		if nd = r.km.insertAt(a, e.Source, st, now); nd == nil {
			return nil
		}
	} else {
		st = nd.val
		if now.Sub(st.last) > SprayWindow {
			st.count = 0
			st.ev.reset()
			st.src, st.mixed = e.Source, false
		}
	}
	if st.src != e.Source {
		st.mixed = true
	}
	st.last = now
	st.count += weight(e)
	st.ev.add(e)

	distinct := 0
	for s, t := range st.subjects {
		if now.Sub(t) > SprayWindow {
			delete(st.subjects, s)
		} else {
			distinct++
		}
	}
	if _, ok := st.subjects[e.Subject]; ok {
		st.subjects[e.Subject] = now
	} else if len(st.subjects) < SpraySubjectCapacity {
		st.subjects[e.Subject] = now
		distinct++
	}
	cooling := st.emitted && now.Sub(st.lastEmit) < SprayCooldown
	r.km.touch(nd, distinct >= SpraySubjects || cooling)
	if distinct < SpraySubjects || cooling {
		return nil
	}
	st.emitted = true
	st.lastEmit = now
	src := st.src
	if st.mixed {
		src = ""
	}
	s := a.String()
	f := detect.Finding{
		RuleID: SprayID, Revision: SprayRevision, Severity: detect.SevHigh, Confidence: detect.ConfMedium,
		GroupKey: s, Title: "Failed sign-ins across many accounts from one address",
		At: now, Source: src, RemoteAddr: s, Count: st.count, Evidence: st.ev.list(),
	}
	st.count = 0
	st.ev.reset()
	return []detect.Finding{f}
}

// expire drops addresses whose window has passed and whose cooldown has
// ended, visiting only those whose recorded deadline has passed.
func (r *Spray) expire(now time.Time) {
	r.lastSweep = now
	r.km.expireDue(now, func(nd *kmNode[netip.Addr, *sprayState]) (time.Time, bool) {
		st := nd.val
		return expireWindowCooldown(&r.km, nd, st.last, st.lastEmit, st.emitted, SprayWindow, SprayCooldown, now)
	})
}

func (r *Spray) Tick(t time.Time) []detect.Finding {
	now, rebased := r.clk.tick(t)
	if rebased {
		r.km.dropFuture(func(st *sprayState) bool { return st.last.After(now) || st.lastEmit.After(now) })
		r.lastSweep = time.Time{}
	}
	r.expire(now)
	return nil
}

func (r *Spray) Stats() detect.RuleStats {
	return detect.RuleStats{Entries: r.km.len(), Capacity: SprayCapacity, Dropped: r.km.dropped,
		Evicted: r.km.evicted, EvictedActive: r.km.evictedActive, ClockRebased: r.clk.rebased}
}
