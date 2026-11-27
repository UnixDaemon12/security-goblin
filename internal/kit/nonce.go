package kit

import (
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"
)

// DefaultNoncesPerKey is the nonce cache's cap per key (6.2, check 7), a
// documented default, and its floor: a consumer sends one provider at
// most N = 1,024 signed requests per key in any 360 s (set 2's polling
// rule), so a lower cap could answer an honest consumer busy. N fits only
// with that window read as closed (361 whole seconds, the span of check
// 5's window) and revokes counted (13.3).
const DefaultNoncesPerKey = 1024

// MaxNoncesPerKey is the highest cap NewNonceCache takes (13.3). Check
// sweeps a key's expired nonces under the cache's one lock before it
// counts, so the cap bounds both the memory one key can pin and the work
// of every Check that key's requests cause. 65,536 is 64 times the floor:
// room for any honest polling plan, while one key still cannot make each
// Check walk an unbounded map.
const MaxNoncesPerKey = 65536

// NonceVerdict is check 7's outcome.
type NonceVerdict int

const (
	// NonceFresh: not seen; stored (but for a revoke into a full cache).
	NonceFresh NonceVerdict = iota
	// NonceReplay: seen within its window: a signed 401 replay.
	NonceReplay
	// NonceBusy: the key's cache is full: a signed 503 busy. Nothing is
	// evicted.
	NonceBusy
)

// NonceCache is check 7's cache (6.2): (key ID, nonce) pairs, each kept
// until its request's own timestamp is more than 5 minutes old, capped
// per key. A full cache refuses new requests rather than evicting, but
// never a revoke. It lives in memory only: the start-up floor (check 6)
// covers what a restart forgets. Only requests that passed checks 2 to 6
// reach it. It prints as "kit.NonceCache" for every fmt verb and in
// log/slog, and is safe for concurrent use. The zero NonceCache, which
// NewNonceCache returns with its error, holds nothing and fails closed:
// Check answers busy to every request, a revoke included, Len is 0 and
// Forget does nothing.
type NonceCache struct{ cache **nonceState }

// nonceState is what a NonceCache holds.
type nonceState struct {
	mu     sync.Mutex
	perKey int
	seen   map[KeyID]map[[16]byte]uint64 // nonce -> its request's timestamp
}

// String gives "kit.NonceCache".
func (NonceCache) String() string { return "kit.NonceCache" }

// GoString gives "kit.NonceCache".
func (c NonceCache) GoString() string { return c.String() }

// Format gives "kit.NonceCache" for every verb and flag.
func (c NonceCache) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// LogValue gives "kit.NonceCache" in log/slog.
func (c NonceCache) LogValue() slog.Value { return slog.StringValue(c.String()) }

// NewNonceCache makes a cache holding at most perKey nonces per key; 0
// means DefaultNoncesPerKey. A cap below DefaultNoncesPerKey or above
// MaxNoncesPerKey is refused with the zero NonceCache (13.3).
func NewNonceCache(perKey int) (NonceCache, error) {
	if perKey == 0 {
		perKey = DefaultNoncesPerKey
	}
	if perKey < DefaultNoncesPerKey {
		return NonceCache{}, malformed("a nonce cache holds at least 1024 nonces per key")
	}
	if perKey > MaxNoncesPerKey {
		return NonceCache{}, malformed("a nonce cache holds at most 65536 nonces per key")
	}
	return newNonceCache(perKey), nil
}

// newNonceCache makes a cache of any cap: the nonces vector's 3 is a test
// value, never a configuration.
func newNonceCache(perKey int) NonceCache {
	st := &nonceState{perKey: perKey, seen: map[KeyID]map[[16]byte]uint64{}}
	return NonceCache{&st}
}

// state is what the cache holds, or nil for the zero NonceCache.
func (c NonceCache) state() *nonceState {
	if c.cache == nil {
		return nil
	}
	return *c.cache
}

// Check looks up and records (id, nonce) for a request whose timestamp is
// ts, at now. A revoke is checked like any request, but when the key's
// cache is full it is let through without being stored: a revoke is
// idempotent, so a replay only revokes again, and a thief who fills a
// key's cache cannot block its revoke. The zero NonceCache answers busy,
// a revoke included: with no cache, no replay can be checked.
func (c NonceCache) Check(id KeyID, nonce [16]byte, ts uint64, now time.Time, revoke bool) NonceVerdict {
	st := c.state()
	if st == nil {
		return NonceBusy
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	m := st.seen[id]
	if m == nil {
		m = map[[16]byte]uint64{}
		st.seen[id] = m
	}
	for n, t := range m {
		if expired(t, now) {
			delete(m, n)
		}
	}
	if _, ok := m[nonce]; ok {
		return NonceReplay
	}
	if len(m) >= st.perKey {
		if !revoke {
			return NonceBusy
		}
		if len(m) >= st.perKey+RevokeReserve {
			return NonceFresh
		}
	}
	m[nonce] = ts
	return NonceFresh
}

// Len is how many nonces the cache holds for id, expired ones included
// until the key's next Check; 0 for the zero NonceCache.
func (c NonceCache) Len(id KeyID) int {
	st := c.state()
	if st == nil {
		return 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.seen[id])
}

// Forget drops a key's nonces, when its record is gone. It does nothing
// on the zero NonceCache.
func (c NonceCache) Forget(id KeyID) {
	st := c.state()
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.seen, id)
}

// expired: the request's timestamp is more than 5 minutes old, so check 5
// refuses a replay of it on its own.
func expired(ts uint64, now time.Time) bool {
	return now.Unix()-int64(ts) > int64(MaxBehind/time.Second)
}
