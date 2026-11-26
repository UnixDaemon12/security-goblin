// Package intake receives log frames from the network and local files, bounds
// them, attributes them to a configured source, and hands parse.Records to a
// Sink. It never parses vendor content and never trusts identity claimed in a
// message: source identity comes from the transport (peer address allow-list,
// TLS client certificate pin, or HTTP bearer token) checked against config.
package intake

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/UnixDaemon12/security-goblin/internal/parse"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Sink accepts records without blocking. false means the queue is full: the
// listener counts a drop for that source (visible gap) and moves on.
//
// Ownership: once Offer returns true the sink (the engine) owns rec.Body and
// rec.Line; the caller must not read, modify or reuse that memory again.
// After false the caller still owns it. emit hands Offer a fresh copy of
// every frame, so pooled read buffers are never shared with the sink.
type Sink interface {
	Offer(rec parse.Record) bool
}

// CountKind names an intake-side counter.
type CountKind uint8

const (
	CountRefused        CountKind = iota + 1 // peer/token/cert not allowed; source "" if unattributable
	CountOversize                            // frame over limit
	CountDropped                             // sink full
	CountMalformedFrame                      // framing/syslog header broken beyond recovery
	// CountDeferred: the sink refused a record that the listener kept and
	// will offer again later (the file tailer re-reads it next poll). A
	// delay, not a drop.
	CountDeferred
)

// Counter receives intake counters. Implementations must be cheap and
// concurrency-safe; the engine folds them into store.SourceCounter deltas.
type Counter interface {
	Count(source string, kind CountKind)
}

// Table is an immutable snapshot of enabled sources used for attribution.
// Swap a new one in with Routes.Store when configuration changes.
type Table struct {
	sources []route
	tokens  map[[32]byte]string // sha256(token) -> source id
}

type route struct {
	id       string
	typ      store.SourceType
	prefixes []netip.Prefix
	certPin  [32]byte
	hasPin   bool
}

// NewTable builds a snapshot from source configs. Disabled sources and
// unparseable CIDRs are skipped (the web layer validates on save).
func NewTable(srcs []store.Source) *Table {
	t := &Table{tokens: make(map[[32]byte]string)}
	for _, s := range srcs {
		if !s.Enabled {
			continue
		}
		r := route{id: s.ID, typ: s.Type}
		for _, c := range s.AllowCIDRs {
			if p, err := netip.ParsePrefix(c); err == nil {
				r.prefixes = append(r.prefixes, p.Masked())
			} else if a, err := netip.ParseAddr(c); err == nil {
				r.prefixes = append(r.prefixes, netip.PrefixFrom(a, a.BitLen()))
			}
		}
		if len(s.ClientCertSHA256) == 64 {
			if b, ok := decodeHex32(s.ClientCertSHA256); ok {
				r.certPin, r.hasPin = b, true
			}
		}
		if s.Type == store.SourceHTTP && len(s.TokenHash) == 32 {
			var h [32]byte
			copy(h[:], s.TokenHash)
			t.tokens[h] = s.ID
		}
		t.sources = append(t.sources, r)
	}
	return t
}

// ByPeer returns the source for a network peer on a transport type. The most
// specific matching prefix wins; ties go to the first configured source.
// For syslog-tls with a pinned cert, certSHA256 must match.
func (t *Table) ByPeer(typ store.SourceType, peer netip.Addr, certSHA256 *[32]byte) (string, bool) {
	peer = peer.Unmap()
	best, bestBits := "", -1
	for _, r := range t.sources {
		if r.typ != typ {
			continue
		}
		if r.hasPin && (certSHA256 == nil || subtle.ConstantTimeCompare(r.certPin[:], certSHA256[:]) != 1) {
			continue
		}
		for _, p := range r.prefixes {
			if p.Contains(peer) && p.Bits() > bestBits {
				best, bestBits = r.id, p.Bits()
			}
		}
	}
	return best, bestBits >= 0
}

// ByToken returns the HTTP source for a bearer token. The map lookup is on a
// SHA-256 digest, so timing does not reveal token prefixes.
func (t *Table) ByToken(token string) (string, bool) {
	if len(token) < 32 || len(token) > 256 {
		return "", false
	}
	id, ok := t.tokens[sha256.Sum256([]byte(token))]
	return id, ok
}

// Routes holds the live table. Store also wakes every listener waiting in
// changed, so connections attributed under the old table are re-checked
// (TCP and TLS listeners close those that no longer attribute to the same
// source). The zero value is ready to use; do not copy a Routes.
type Routes struct {
	p  atomic.Pointer[Table]
	mu sync.Mutex
	ch chan struct{} // closed and cleared by Store; nil when nobody waits
}

// Store swaps in t and wakes the listeners waiting for a change.
func (r *Routes) Store(t *Table) {
	r.p.Store(t)
	r.mu.Lock()
	if r.ch != nil {
		close(r.ch)
		r.ch = nil
	}
	r.mu.Unlock()
}

// changed returns a channel closed by the next Store. Take it before
// loading the table, so a Store between the two is never missed.
func (r *Routes) changed() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ch == nil {
		r.ch = make(chan struct{})
	}
	return r.ch
}
func (r *Routes) Load() *Table {
	if t := r.p.Load(); t != nil {
		return t
	}
	return &Table{}
}

func decodeHex32(s string) ([32]byte, bool) {
	var out [32]byte
	for i := 0; i < 32; i++ {
		hi, ok1 := unhex(s[2*i])
		lo, ok2 := unhex(s[2*i+1])
		if !ok1 || !ok2 {
			return out, false
		}
		out[i] = hi<<4 | lo
	}
	return out, true
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
