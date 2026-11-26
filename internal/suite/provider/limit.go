package provider

import (
	"net/netip"
	"time"
)

// maxLimited is how many addresses the limiter holds: internal/auth
// Throttle's entry cap (4096), the one part of it 4.3 reuses. Its /64
// keying and its global limit are not reused: pairing limits key on the
// full address, and there is no window-wide limit.
const maxLimited = 4096

// What failed (4.3: starts and finishes are each limited).
const (
	failStart = iota
	failFinish
)

// The documented defaults (4.3).
const (
	failGap    = 5 * time.Second // 1 failure every 5 s
	failMinute = 3               // 3 a minute
	failWindow = 3               // after 3, the rest of the window
)

// limiter limits failing pairing requests per full client address (4.3).
// It is told only of requests that failed: a start whose gate verifies or
// a finish whose tag verifies never reaches it, so it never refuses one.
// It runs the same with or without a window; its window count starts
// again with every window epoch (opened or closed).
type limiter struct {
	addrs  map[netip.Addr]*addrFails
	pruned time.Time // the last prune: at most one a second
	scans  int       // prunes run, for the tests
}

type addrFails struct {
	recent [2][]time.Time // counted failures in the last minute, by kind
	total  int            // counted failures in this epoch
	epoch  uint64
	last   time.Time
}

func newLimiter() *limiter { return &limiter{addrs: map[netip.Addr]*addrFails{}} }

// fail records a failing request of kind from a, and reports whether it
// is limited: its answer is then the unknown-path answer. A limited
// failure is not counted. With the table full of live entries, a new
// address is limited rather than any entry evicted; the full table is
// scanned for entries that limit nothing at most once a second, so a
// stream of new addresses costs no scan each.
func (l *limiter) fail(kind int, a netip.Addr, now time.Time, epoch uint64) bool {
	f := l.addrs[a]
	if f == nil {
		if len(l.addrs) >= maxLimited && (now.Sub(l.pruned) >= time.Second || now.Before(l.pruned)) {
			l.prune(now, epoch)
		}
		if len(l.addrs) >= maxLimited {
			return true
		}
		f = &addrFails{epoch: epoch}
		l.addrs[a] = f
	}
	if f.epoch != epoch {
		f.total, f.epoch = 0, epoch
	}
	r := f.recent[kind][:0]
	for _, t := range f.recent[kind] {
		if now.Sub(t) < time.Minute {
			r = append(r, t)
		}
	}
	f.recent[kind] = r
	f.last = now
	switch {
	case f.total >= failWindow:
		return true
	case len(r) > 0 && now.Sub(r[len(r)-1]) < failGap:
		return true
	case len(r) >= failMinute:
		return true
	}
	f.recent[kind] = append(r, now)
	f.total++
	return false
}

// prune drops entries that limit nothing any more: no failure in the last
// minute, and either from another epoch or short of the window's lockout.
func (l *limiter) prune(now time.Time, epoch uint64) {
	l.scans++
	l.pruned = now
	for a, f := range l.addrs {
		if now.Sub(f.last) >= time.Minute && (f.epoch != epoch || f.total < failWindow) {
			delete(l.addrs, a)
		}
	}
}
