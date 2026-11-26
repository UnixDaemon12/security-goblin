package rules

import (
	"net/netip"
	"sort"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// burstConfig parameterizes a count-in-sliding-window tracker.
type burstConfig struct {
	threshold int           // events needed inside window
	window    time.Duration // sliding window on trusted receipt time
	cooldown  time.Duration // minimum gap between findings for one key
	capacity  int           // hard cap on tracked keys
}

// burstState is one key's state. count and ev describe the events since the
// previous finding for this key, in a chain where consecutive events are at
// most one window apart; a longer gap starts a new chain.
type burstState struct {
	times    tsRing
	last     time.Time
	lastEmit time.Time
	emitted  bool
	count    int
	ev       evidence
	src      string // source of the chain's first event
	mixed    bool   // the chain has events from more than one source
}

func (s *burstState) consume() {
	s.count = 0
	s.ev.reset()
}

type burstTracker[K comparable] struct {
	cfg       burstConfig
	km        keyMap[K, *burstState]
	lastSweep time.Time
}

func newBurstTracker[K comparable](cfg burstConfig) burstTracker[K] {
	// Hot keys (fired or cooling down) may be evicted, last: forgetting one
	// costs at most a repeated finding, never a missed one.
	km := newKeyMap[K, *burstState](cfg.capacity, true)
	km.lastSeen, km.window = func(s *burstState) time.Time { return s.last }, cfg.window
	// A key inserted at t is seen at t, so it cannot expire before
	// t+window+1ns.
	km.enableExpiry(cfg.window+time.Nanosecond, func(s *burstState) time.Time { return s.last.Add(cfg.window + time.Nanosecond) })
	return burstTracker[K]{cfg: cfg, km: km}
}

// observe records one event for k at trusted time now. It reports true when
// the threshold is met inside the window and the key is not cooling down; the
// caller then builds the finding from the state and calls consume.
func (b *burstTracker[K]) observe(k K, e *event.Event, now time.Time) (*burstState, bool) {
	return b.observeN(k, e, now, 1)
}

// observeN is observe for an event that stands for n >= 1 occurrences (see
// weight). It pushes min(n, threshold) receipt times and adds n to count.
func (b *burstTracker[K]) observeN(k K, e *event.Event, now time.Time, n int) (*burstState, bool) {
	nd := b.km.get(k)
	var st *burstState
	if nd == nil {
		if b.km.full() && (b.lastSweep.IsZero() || now.Sub(b.lastSweep) >= sweepEvery) {
			b.expire(now)
		}
		st = &burstState{times: newTSRing(b.cfg.threshold), src: e.Source}
		if nd = b.km.insertAt(k, e.Source, st, now); nd == nil {
			return nil, false
		}
	} else {
		st = nd.val
		if now.Sub(st.last) > b.cfg.window {
			st.times.reset()
			st.consume()
			st.src, st.mixed = e.Source, false
		}
	}
	if st.src != e.Source {
		st.mixed = true
	}
	for i := 0; i < n && i < b.cfg.threshold; i++ {
		st.times.push(now)
	}
	st.count += n
	st.ev.add(e)
	st.last = now
	inWindow := st.times.full() && now.Sub(st.times.oldest()) <= b.cfg.window
	cooling := st.emitted && now.Sub(st.lastEmit) < b.cfg.cooldown
	fire := inWindow && !cooling
	if fire {
		st.emitted = true
		st.lastEmit = now
	}
	b.km.touch(nd, inWindow || cooling || fire)
	return st, fire
}

// expire drops keys whose window has passed and whose cooldown has ended.
// It visits only keys whose recorded deadline has passed (see keyMap).
func (b *burstTracker[K]) expire(now time.Time) {
	b.lastSweep = now
	b.km.expireDue(now, func(nd *kmNode[K, *burstState]) (time.Time, bool) {
		return expireWindowCooldown(&b.km, nd, nd.val.last, nd.val.lastEmit, nd.val.emitted, b.cfg.window, b.cfg.cooldown, now)
	})
}

// expireWindowCooldown is the expiry test shared by the burst trackers and
// auth.spray: a key goes once now is more than window after its last event
// and (if it fired) at least cooldown after its last finding. Otherwise it
// returns the deadline of a condition that does not hold yet: the key
// cannot expire before it.
func expireWindowCooldown[K comparable, V any](km *keyMap[K, V], nd *kmNode[K, V], last, lastEmit time.Time, emitted bool,
	window, cooldown time.Duration, now time.Time) (time.Time, bool) {
	if now.Sub(last) <= window {
		return last.Add(window + time.Nanosecond), true
	}
	if emitted && now.Sub(lastEmit) < cooldown {
		return lastEmit.Add(cooldown), true
	}
	km.remove(nd)
	return time.Time{}, false
}

// tick expires idle keys at Tick time t, first rebasing the rule clock when
// t lies far behind it (keys stamped after t are dropped).
func (b *burstTracker[K]) tick(clk *clock, t time.Time) {
	now, rebased := clk.tick(t)
	if rebased {
		b.km.dropFuture(func(st *burstState) bool { return st.last.After(now) || st.lastEmit.After(now) })
		b.lastSweep = time.Time{}
	}
	b.expire(now)
}

func (b *burstTracker[K]) stats(clk *clock, capacity int) detect.RuleStats {
	return detect.RuleStats{Entries: b.km.len(), Capacity: capacity, Dropped: b.km.dropped,
		Evicted: b.km.evicted, EvictedActive: b.km.evictedActive, ClockRebased: clk.rebased}
}

// rlState is one key of a rate-limited emitter. pending and ev describe the
// events not yet reported in a finding.
type rlState struct {
	lastEmit time.Time
	emitted  bool
	pending  int
	ev       evidence
	at       time.Time
	src      string // fields of the most recent event
	subj     string
	remote   netip.Addr
}

func (s *rlState) consume() {
	s.pending = 0
	s.ev.reset()
}

// rateLimiter emits on the first event for a key, then at most once per
// cooldown, carrying the count and evidence of events suppressed meanwhile.
// Suppressed events are reported by the next event after the cooldown or by
// Tick, so none are lost while the key is tracked. Keys with pending events
// are hot and are evicted last; idle keys only hold a cooldown and are
// evicted first. A hot key is evicted only by keyMap's last fallback (a
// source under its share admitting a key while the map holds only hot
// keys); its pending events are then reported at once, ahead of the
// cooldown, by the rule that drains takeEvicted after observe (v7 DN-05),
// instead of being discarded. Reporting early was chosen over refusing the
// new key: a refusal would let one noisy source blind the rule to a new
// account or configuration change elsewhere, while an early report only
// spends one extra finding per eviction.
type rateLimiter[K comparable] struct {
	cooldown  time.Duration
	capacity  int
	km        keyMap[K, *rlState]
	lastSweep time.Time
	ready     []*kmNode[K, *rlState] // scratch for tick
}

func newRateLimiter[K comparable](cooldown time.Duration, capacity int) rateLimiter[K] {
	km := newKeyMap[K, *rlState](capacity, false)
	km.keepEvictedHot = true
	// A new key fires on its first event, so its cooldown ends at
	// insertion time + cooldown.
	km.enableExpiry(cooldown, func(s *rlState) time.Time { return s.lastEmit.Add(cooldown) })
	return rateLimiter[K]{cooldown: cooldown, capacity: capacity, km: km}
}

// takeEvicted calls emit for every key evicted with pending events since
// the last call (see rateLimiter). The state is consumed after emit.
func (r *rateLimiter[K]) takeEvicted(emit func(K, *rlState)) {
	r.km.takeEvictedHot(func(k K, st *rlState) {
		if st.pending > 0 {
			emit(k, st)
			st.consume()
		}
	})
}

func (r *rateLimiter[K]) observe(k K, e *event.Event, now time.Time) (*rlState, bool) {
	nd := r.km.get(k)
	if nd == nil {
		if r.km.full() && (r.lastSweep.IsZero() || now.Sub(r.lastSweep) >= sweepEvery) {
			r.sweep(now)
		}
		if nd = r.km.insertAt(k, e.Source, &rlState{}, now); nd == nil {
			return nil, false
		}
	}
	st := nd.val
	st.pending++
	st.ev.add(e)
	st.at = now
	st.src, st.subj, st.remote = e.Source, e.Subject, e.RemoteAddr
	fire := !st.emitted || now.Sub(st.lastEmit) >= r.cooldown
	if fire {
		st.emitted = true
		st.lastEmit = now
	}
	// On fire the caller consumes the pending events at once.
	r.km.touch(nd, !fire)
	if nd.pidx >= 0 {
		// A parked key (due with unreported events) always fires here:
		// queue it again at its new cooldown end.
		r.km.schedule(nd, st.lastEmit.Add(r.cooldown))
	}
	return st, fire
}

// sweep deletes idle keys whose cooldown has ended. Keys with pending events
// stay until tick reports them (they are parked for it).
func (r *rateLimiter[K]) sweep(now time.Time) {
	r.lastSweep = now
	r.km.expireDue(now, func(nd *kmNode[K, *rlState]) (time.Time, bool) { return r.settle(nd, now, nil) })
}

// settle is the expiry test for one key whose recorded deadline has passed.
// A key whose cooldown has ended is deleted when idle; with pending events
// it is added to ready when ready is not nil (tick reports it), else parked.
// A key still cooling down returns its cooldown end.
func (r *rateLimiter[K]) settle(nd *kmNode[K, *rlState], now time.Time, ready *[]*kmNode[K, *rlState]) (time.Time, bool) {
	st := nd.val
	if now.Sub(st.lastEmit) < r.cooldown {
		return st.lastEmit.Add(r.cooldown), true
	}
	switch {
	case st.pending == 0:
		r.km.remove(nd)
	case ready != nil:
		*ready = append(*ready, nd)
	default:
		r.km.park(nd)
	}
	return time.Time{}, false
}

// tick reports keys with pending events whose cooldown has ended, then
// deletes idle keys. A Tick far behind the rule clock rebases it first:
// cooldowns stamped in the future end at once, so pending events are
// reported now instead of being held until the future time. Keys are
// reported least recently seen first (hot keys, then cold ones), so the
// order of findings and of the recency lists is deterministic.
func (r *rateLimiter[K]) tick(clk *clock, t time.Time, emit func(K, *rlState)) {
	now, rebased := clk.tick(t)
	if rebased {
		r.lastSweep = time.Time{}
		for _, nd := range r.km.m {
			st := nd.val
			if st.lastEmit.After(now) {
				st.lastEmit = now.Add(-r.cooldown)
			}
			if st.at.After(now) {
				st.at = now
			}
		}
		r.km.requeueAll(func(st *rlState) time.Time { return st.lastEmit.Add(r.cooldown) })
	}
	ready := r.ready[:0]
	r.km.takeParked(func(nd *kmNode[K, *rlState]) {
		if due, keep := r.settle(nd, now, &ready); keep {
			r.km.schedule(nd, due)
		}
	})
	r.km.expireDue(now, func(nd *kmNode[K, *rlState]) (time.Time, bool) { return r.settle(nd, now, &ready) })
	sort.Slice(ready, func(i, j int) bool {
		if ready[i].hot != ready[j].hot {
			return ready[i].hot
		}
		return ready[i].seq < ready[j].seq
	})
	for i, nd := range ready {
		ready[i] = nil
		st := nd.val
		st.lastEmit = now
		emit(nd.key, st)
		st.consume()
		r.km.touch(nd, false)
		if r.cooldown > 0 {
			r.km.schedule(nd, now.Add(r.cooldown))
		} else {
			r.km.remove(nd) // idle with its cooldown over: the sweep's test
		}
	}
	r.ready = ready[:0]
	r.lastSweep = now
}

func (r *rateLimiter[K]) stats(clk *clock) detect.RuleStats {
	return detect.RuleStats{Entries: r.km.len(), Capacity: r.capacity, Dropped: r.km.dropped,
		Evicted: r.km.evicted, ClockRebased: clk.rebased}
}
