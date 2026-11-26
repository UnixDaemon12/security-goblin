package auth

// Adapted from Queue Goblin internal/auth (session.go, Throttle). Change:
// when the address table is full, the entry whose newest failure is oldest is
// evicted, never an arbitrary one.

import (
	"net/netip"
	"sync"
	"time"
)

// Throttle limits failed sign-ins (and other secret checks) per client
// address, per target account and overall, over a sliding window.
//
// Each attempt records the account it was against ("" when there is none,
// such as a setup code or an API token). A success refunds only the
// failures against the account that just proved its secret, from that
// address: signing in to one's own account never clears guesses against
// another account.
//
// Not guaranteed: an attacker with many addresses can use the global budget
// to slow sign-ins for unknown addresses (addresses that signed in
// successfully recently are exempt from the global limit), and can use the
// per-account budget to keep one account from signing in from addresses
// where it has not signed in recently (lock-out for up to Window); state is
// in memory only and resets on restart.
type Throttle struct {
	mu        sync.Mutex
	fails     map[netip.Addr][]attempt
	userFails map[string][]time.Time
	global    []time.Time
	blocked   map[netip.Addr]time.Time // when a block was last reported, for once-per-window audit
	known     map[netip.Addr]time.Time // addresses with a recent success: exempt from Global
	knownUser map[knownKey]time.Time   // (address, account) with a recent success: exempt from PerUser
	PerAddr   int
	PerUser   int // failures against one account from addresses not known for it
	Global    int
	Window    time.Duration
	Now       func() time.Time
	MaxAddrs  int // also bounds the accounts tracked
}

type attempt struct {
	at   time.Time
	user string
}

type knownKey struct {
	addr netip.Addr
	user string
}

const (
	knownFor = 30 * 24 * time.Hour
	maxKnown = 64
	// maxUserKey bounds an account name used as a key; longer names (never
	// valid) all count against one key.
	maxUserKey = 64
)

// throttleKey is the address a limit counts against: IPv6 by its /64, since
// one host usually holds a whole /64.
func throttleKey(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}

func userKey(user string) string {
	if len(user) > maxUserKey {
		return user[:maxUserKey]
	}
	return user
}

// NewThrottle returns the defaults: 5 failures per address, 20 per account
// and 50 overall per 15 minutes, at most 4096 tracked addresses.
func NewThrottle(now func() time.Time) *Throttle {
	if now == nil {
		now = time.Now
	}
	return &Throttle{fails: map[netip.Addr][]attempt{}, userFails: map[string][]time.Time{}, blocked: map[netip.Addr]time.Time{},
		known: map[netip.Addr]time.Time{}, knownUser: map[knownKey]time.Time{},
		PerAddr: 5, PerUser: 20, Global: 50, Window: 15 * time.Minute, Now: now, MaxAddrs: 4096}
}

// Begin is BeginFor with no account (setup codes, API tokens).
func (t *Throttle) Begin(addr netip.Addr) (ok bool, wait time.Duration, firstBlock bool) {
	return t.BeginFor(addr, "")
}

// BeginFor counts an attempt from addr against account user before its
// secret is checked, so parallel attempts cannot all slip under the limit;
// SucceedFor or RefundFor takes it back. It reports whether addr may try
// now, how long to wait if not, and whether this is the first refusal for
// addr in the current window (so a caller can audit a block once, not on
// every request).
func (t *Throttle) BeginFor(addr netip.Addr, user string) (ok bool, wait time.Duration, firstBlock bool) {
	addr, user = throttleKey(addr), userKey(user)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.Now()
	t.global = prune(t.global, now, t.Window)
	if f := pruneAttempts(t.fails[addr], now, t.Window); len(f) == 0 {
		delete(t.fails, addr)
	} else {
		t.fails[addr] = f
	}
	if user != "" {
		if f := prune(t.userFails[user], now, t.Window); len(f) == 0 {
			delete(t.userFails, user)
		} else {
			t.userFails[user] = f
		}
	}
	refuse := func(until time.Time) (bool, time.Duration, bool) {
		last, seen := t.blocked[addr]
		first := !seen || now.Sub(last) > t.Window
		if first {
			t.noteBlockLocked(addr, now)
		}
		return false, max(until.Sub(now), time.Second), first
	}
	if f := t.fails[addr]; len(f) >= t.PerAddr {
		return refuse(f[0].at.Add(t.Window))
	}
	if seen, ok := t.known[addr]; ok && now.Sub(seen) > knownFor {
		delete(t.known, addr)
	}
	if user != "" {
		k := knownKey{addr, user}
		if seen, ok := t.knownUser[k]; ok && now.Sub(seen) > knownFor {
			delete(t.knownUser, k)
		}
		if _, trusted := t.knownUser[k]; !trusted && t.PerUser > 0 && len(t.userFails[user]) >= t.PerUser {
			return refuse(t.userFails[user][0].Add(t.Window))
		}
	}
	if _, trusted := t.known[addr]; len(t.global) >= t.Global && !trusted {
		return refuse(t.global[0].Add(t.Window))
	}
	if _, ok := t.fails[addr]; !ok && len(t.fails) >= max(t.MaxAddrs, 1) {
		t.evictOldestLocked()
	}
	t.fails[addr] = append(t.fails[addr], attempt{now, user})
	if user != "" {
		if _, ok := t.userFails[user]; !ok && len(t.userFails) >= max(t.MaxAddrs, 1) {
			t.evictOldestUserLocked()
		}
		t.userFails[user] = append(t.userFails[user], now)
	}
	t.global = append(t.global, now)
	return true, 0, false
}

func (t *Throttle) noteBlockLocked(addr netip.Addr, now time.Time) {
	if _, ok := t.blocked[addr]; !ok && len(t.blocked) >= max(t.MaxAddrs, 1) {
		delete(t.blocked, oldestKey(t.blocked))
	}
	t.blocked[addr] = now
}

// oldestKey returns the key with the earliest time (map must be non-empty).
func oldestKey[K comparable](m map[K]time.Time) K {
	var oldest K
	var at time.Time
	first := true
	for k, v := range m {
		if first || v.Before(at) {
			oldest, at, first = k, v, false
		}
	}
	return oldest
}

// evictOldestLocked drops the address whose newest failure is oldest.
func (t *Throttle) evictOldestLocked() {
	var oldest netip.Addr
	var at time.Time
	found := false
	for k, v := range t.fails {
		newest := v[len(v)-1].at
		if !found || newest.Before(at) || (newest.Equal(at) && k.Less(oldest)) {
			oldest, at, found = k, newest, true
		}
	}
	if found {
		delete(t.fails, oldest)
	}
}

// evictOldestUserLocked drops the account whose newest failure is oldest.
func (t *Throttle) evictOldestUserLocked() {
	var oldest string
	var at time.Time
	found := false
	for k, v := range t.userFails {
		newest := v[len(v)-1]
		if !found || newest.Before(at) || (newest.Equal(at) && k < oldest) {
			oldest, at, found = k, newest, true
		}
	}
	if found {
		delete(t.userFails, oldest)
	}
}

// Refund is RefundFor with no account.
func (t *Throttle) Refund(addr netip.Addr) { t.RefundFor(addr, "") }

// RefundFor takes back one attempt counted by BeginFor(addr, user) that
// tested no secret.
func (t *Throttle) RefundFor(addr netip.Addr, user string) {
	addr, user = throttleKey(addr), userKey(user)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refundLocked(addr, user)
}

func (t *Throttle) refundLocked(addr netip.Addr, user string) {
	f := t.fails[addr]
	for i := len(f) - 1; i >= 0; i-- {
		if f[i].user == user {
			f = append(f[:i], f[i+1:]...)
			break
		}
	}
	if len(f) == 0 {
		delete(t.fails, addr)
	} else {
		t.fails[addr] = f
	}
	if user != "" {
		if u := t.userFails[user]; len(u) <= 1 {
			delete(t.userFails, user)
		} else {
			t.userFails[user] = u[:len(u)-1]
		}
	}
	if len(t.global) > 0 {
		t.global = t.global[:len(t.global)-1]
	}
}

// Succeed is SucceedFor with no account.
func (t *Throttle) Succeed(addr netip.Addr) { t.SucceedFor(addr, "") }

// SucceedFor takes back the attempt counted by BeginFor(addr, user), clears
// the failures from addr against user only (never those against another
// account), and marks the address as known (exempt from the global limit)
// and the address as known for user (exempt from the per-account limit).
// An invalid (unattributed) address is never marked known.
func (t *Throttle) SucceedFor(addr netip.Addr, user string) {
	addr, user = throttleKey(addr), userKey(user)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refundLocked(addr, user)
	f := t.fails[addr][:0]
	for _, a := range t.fails[addr] {
		if a.user != user {
			f = append(f, a)
		}
	}
	if len(f) == 0 {
		delete(t.fails, addr)
		delete(t.blocked, addr)
	} else {
		t.fails[addr] = f
	}
	if !addr.IsValid() {
		return
	}
	now := t.Now()
	if _, ok := t.known[addr]; !ok && len(t.known) >= maxKnown {
		delete(t.known, oldestKey(t.known))
	}
	t.known[addr] = now
	if user != "" {
		k := knownKey{addr, user}
		if _, ok := t.knownUser[k]; !ok && len(t.knownUser) >= maxKnown {
			delete(t.knownUser, oldestKey(t.knownUser))
		}
		t.knownUser[k] = now
	}
}

// Tracked is the number of addresses with failures held (for tests and the
// capacity view).
func (t *Throttle) Tracked() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.fails)
}

func pruneAttempts(as []attempt, now time.Time, window time.Duration) []attempt {
	i := 0
	for i < len(as) && now.Sub(as[i].at) >= window {
		i++
	}
	if i == len(as) {
		return nil
	}
	return as[i:]
}

func prune(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= window {
		i++
	}
	if i == len(ts) {
		return nil
	}
	return ts[i:]
}

// Limiter allows at most Limit events per key per Window (fixed window per
// key), holding at most MaxKeys keys; when full, the key whose window started
// longest ago is evicted. It is safe for concurrent use.
//
// Not guaranteed: a fixed window allows up to 2*Limit events across a window
// boundary; state is in memory only.
type Limiter struct {
	mu      sync.Mutex
	keys    map[string]*window
	Limit   int
	Window  time.Duration
	MaxKeys int
	Now     func() time.Time
}

type window struct {
	start time.Time
	n     int
}

// NewLimiter returns a Limiter.
func NewLimiter(limit int, per time.Duration, maxKeys int, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{keys: map[string]*window{}, Limit: limit, Window: per, MaxKeys: maxKeys, Now: now}
}

// Allow counts one event for key and reports whether it is within the limit
// and, if not, how long until the window resets.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	w := l.keys[key]
	if w != nil && now.Sub(w.start) >= l.Window {
		w.start, w.n = now, 0
	}
	if w == nil {
		if len(l.keys) >= max(l.MaxKeys, 1) {
			l.evictLocked(now)
		}
		w = &window{start: now}
		l.keys[key] = w
	}
	if w.n >= l.Limit {
		return false, max(w.start.Add(l.Window).Sub(now), time.Second)
	}
	w.n++
	return true, 0
}

// Over reports whether key has used its limit in the current window, without
// counting.
func (l *Limiter) Over(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	w := l.keys[key]
	if w == nil || now.Sub(w.start) >= l.Window || w.n < l.Limit {
		return false, 0
	}
	return true, max(w.start.Add(l.Window).Sub(now), time.Second)
}

// Forget drops key.
func (l *Limiter) Forget(key string) {
	l.mu.Lock()
	delete(l.keys, key)
	l.mu.Unlock()
}

func (l *Limiter) evictLocked(now time.Time) {
	var oldest string
	var at time.Time
	found := false
	for k, w := range l.keys {
		if now.Sub(w.start) >= l.Window { // expired: free to drop
			delete(l.keys, k)
			return
		}
		if !found || w.start.Before(at) || (w.start.Equal(at) && k < oldest) {
			oldest, at, found = k, w.start, true
		}
	}
	if found {
		delete(l.keys, oldest)
	}
}

// Len is the number of keys held.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.keys)
}
