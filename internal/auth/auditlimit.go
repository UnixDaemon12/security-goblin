package auth

import (
	"net/netip"
	"sync"
	"time"
)

// Defaults for AuditLimiter.
const (
	// DefaultAuditPerWindow is how many audit rows unauthenticated clients
	// may cause in one window, across all addresses.
	DefaultAuditPerWindow = 32
	// MinAuditPerWindow and MaxAuditPerWindow bound a configured value.
	MinAuditPerWindow = 1
	MaxAuditPerWindow = 1024
	// AuditWindow is the limiter's fixed window (the throttle's window).
	AuditWindow = 15 * time.Minute
)

// AuditLimiter bounds the audit rows that clients who have not signed in
// can cause (throttle blocks): audit rows are never deleted, so without a
// bound a client cycling addresses could grow the audit table until the
// database reaches its size cap and event intake stops.
//
// In each fixed window it lets through the first row for each address key
// (an IPv4 address or an IPv6 /64) while the window's global budget lasts;
// a second row for the same key, and every row once the budget is spent,
// is suppressed and counted. When a window with suppressed rows ends, the
// next Allow or Flush returns that count once, for a single summary row.
// So at most PerWindow + 1 such rows are written per window, and the state
// holds at most PerWindow keys. At a clean shutdown, Drain reports what is
// still counted (an ended window's count and the current window's) once,
// so a stop before the window ends does not lose the count.
type AuditLimiter struct {
	PerWindow int
	Window    time.Duration
	Now       func() time.Time

	mu         sync.Mutex
	start      time.Time // current window's start; zero before the first call
	keys       map[netip.Addr]struct{}
	written    int
	suppressed int // in the current window
	pending    int // suppressed in an ended window, not yet reported
	drained    bool
}

// NewAuditLimiter returns a limiter with perWindow rows per AuditWindow;
// 0 means DefaultAuditPerWindow and other values are clamped to
// MinAuditPerWindow..MaxAuditPerWindow.
func NewAuditLimiter(perWindow int, now func() time.Time) *AuditLimiter {
	if now == nil {
		now = time.Now
	}
	if perWindow == 0 {
		perWindow = DefaultAuditPerWindow
	}
	perWindow = min(max(perWindow, MinAuditPerWindow), MaxAuditPerWindow)
	return &AuditLimiter{PerWindow: perWindow, Window: AuditWindow, Now: now, keys: map[netip.Addr]struct{}{}}
}

// rollLocked starts a new window when the current one has ended, moving its
// suppressed count to pending.
func (l *AuditLimiter) rollLocked(now time.Time) {
	if !l.start.IsZero() && now.Sub(l.start) < l.Window && !now.Before(l.start) {
		return
	}
	l.pending += l.suppressed
	l.start, l.written, l.suppressed = now, 0, 0
	clear(l.keys)
}

// takePendingLocked returns and clears the count to report.
func (l *AuditLimiter) takePendingLocked() int {
	n := l.pending
	l.pending = 0
	return n
}

// Allow reports whether a row for addr may be written now, and the count of
// rows suppressed in an ended window that the caller should record in one
// summary row first (0 for none). It is reported once.
func (l *AuditLimiter) Allow(addr netip.Addr) (write bool, summary int) {
	k := throttleKey(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.drained {
		return false, 0
	}
	l.rollLocked(l.Now())
	summary = l.takePendingLocked()
	if _, seen := l.keys[k]; seen || l.written >= l.PerWindow {
		l.suppressed++
		return false, summary
	}
	l.keys[k] = struct{}{}
	l.written++
	return true, summary
}

// Flush returns the count to record in a summary row once the window that
// suppressed them has ended (0 for none), so a quiet period after an attack
// still gets its summary.
func (l *AuditLimiter) Flush() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.drained {
		return 0
	}
	l.rollLocked(l.Now())
	return l.takePendingLocked()
}

// Drain is for a clean shutdown: it returns, once, every suppressed row not
// yet reported (an ended window's count plus the current window's), for a
// single summary row, and stops the limiter. After it, Allow writes nothing
// and Flush and Drain return 0, so the shutdown summary is the last row
// the limiter causes.
func (l *AuditLimiter) Drain() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.drained {
		return 0
	}
	l.drained = true
	n := l.pending + l.suppressed
	l.pending, l.suppressed = 0, 0
	return n
}
