// Package provider is the provider side of homelab/1 pairing and signed
// exchange (docs/pairing.md): the suite guard and its routes, pairing
// windows, start and finish, the Allow screen's state machine, status,
// signed requests and sealed answers, rotation, revocation, Disconnect
// all, and the pair records kept sealed at rest through Records
// (internal/suite/pairstore). It builds every byte with internal/kit.
//
// Ported from Queue Goblin internal/suite/provider (AGPL-3.0-or-later, same
// author), kit tree pinned byte for byte. Changes: the records store is an
// interface backed by Security Goblin's vault and settings; setting and
// product names are Security Goblin's; Mount and the views of
// internal/suite/views plug in through Config.Views.
//
// A wiring lane mounts Guard in front of the server's router; the Allow
// screen and the admin socket call the Provider's methods after they have
// checked the password and the CSRF token. Nothing here serves a page,
// checks a password or reads a setting from the environment.
package provider

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
)

// Records keeps the pair records and the identity keys sealed at rest
// (6.7). internal/suite/pairstore implements it over the sealed vault and
// the settings table. Load gives nil and no error before the first Save;
// Save returns only once the state is durable, and the provider answers
// only after it returned. Neither ever holds a secret in an error.
type Records interface {
	Load() ([]byte, error)
	Save(plain []byte) error
	SealIdentity(slot string, id kit.Identity) ([]byte, error)
	OpenIdentity(slot string, want kit.KeyID, blob []byte) (kit.Identity, error)
}

// Config is what the wiring lane hands New.
type Config struct {
	// Store keeps the pair records and the identity keys sealed at rest.
	// The wiring builds it only from a vault whose master key lives outside
	// the data directory (6.7).
	Store Records
	// Name, Software and Version go in box_p (3.4): printable, at most 64,
	// 32 and 32 bytes.
	Name, Software, Version string
	// Offered are the bundles and versions this version offers (6.4).
	Offered []kit.BundleVersion
	// Views are the signed view routes (set 2 adds card and events). New
	// refuses a view that is not a canonical suite path with GET or POST,
	// a Serve and a bundle this version offers, or that is routed twice:
	// every view needs a grant.
	Views []View
	// Address is the allowed-hosts setting's address (section 2),
	// scheme://host[:port], or empty when the setting is unset. When set
	// it is the default "address the other tool will use" for the page
	// and the CLI path; when unset the page defaults to the browser's own
	// address and the CLI path needs one given.
	Address string
	// Allowed are AEGIS_SUITE_ALLOWED_HOSTS's addresses, scheme://host[:port]
	// each (section 2): when set, a window opens only for one of them,
	// compared exactly after normalising (3.1), and the first is the
	// default; Address, when also set, must be one of them. New refuses an
	// address that does not normalise (ErrAddressSet).
	Allowed []string
	// TrustedProxies are AEGIS_TRUSTED_PROXIES (section 5).
	TrustedProxies []netip.Prefix
	// ServedSPKI gives the TLS identity of the certificate this tool
	// serves for a TLS server name (3.5): the name the client sent in
	// SNI, or "" when it sent none (an IP-literal address), which must
	// give the certificate served then. nil when it serves plain HTTP
	// only; a finish that arrived over TLS without it fails.
	ServedSPKI func(serverName string) (kit.TLSIdentity, bool)
	// Lockdown is AEGIS_UI_LOCKDOWN: the UI then cannot open a window or
	// Allow, only the CLI path can (2, 3.7). No command uses the CLI path
	// in this version ("aegis pair" is offline), so under lockdown no new
	// pairing can be made.
	Lockdown bool
	// Audit receives the audit records (section 9); nil drops them.
	Audit Auditor
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Started is the process start, for the start-up floor (6.2, check
	// 6); the zero time is Now at New.
	Started time.Time
	// Limits are the documented defaults; the zero value is
	// DefaultLimits.
	Limits Limits
}

// Limits are the spec's documented defaults, one field each.
type Limits struct {
	Window       time.Duration // a window lasts (2): 10 minutes
	Session      time.Duration // a start's session lives (3.2): 10 s
	ProvenStarts int           // proven starts per window (3.2): 4
	Sessions     int           // live sessions at once (3.2): 64
	Pending      time.Duration // a pending request lives after proof or the window's end (3.7): 10 minutes
	FirstUse     time.Duration // awaiting first use (3.7): 30 minutes
	Hold         time.Duration // a held status request (3.9): 25 s
	Overlap      time.Duration // a rotated consumer key stays valid (6.5): 24 h
	OldKeys      time.Duration // old provider keys are kept (6.5, 6.6): 30 days
	Dormant      time.Duration // no accepted request suspends a pair (6.4): 90 days
	NoncesPerKey int           // the nonce cache per key (6.2, 13.3): 1024; 1,024 to 65,536, else New refuses
	Refused      int           // refused requests the window page lists (9): 32
}

// DefaultLimits are the spec's defaults.
func DefaultLimits() Limits {
	return Limits{Window: 10 * time.Minute, Session: 10 * time.Second, ProvenStarts: 4, Sessions: 64,
		Pending: 10 * time.Minute, FirstUse: 30 * time.Minute, Hold: 25 * time.Second, Overlap: 24 * time.Hour,
		OldKeys: 30 * 24 * time.Hour, Dormant: 90 * 24 * time.Hour, NoncesPerKey: kit.DefaultNoncesPerKey, Refused: 32}
}

// Provider is the provider side. It prints as "provider.Provider" for
// every fmt verb and in log/slog, and keeps everything it holds (the
// window's code, the sessions' keys, the identity keys, the records) two
// pointers deep. Its methods are safe for concurrent use.
type Provider struct{ secrets **state }

// String gives "provider.Provider".
func (Provider) String() string { return "provider.Provider" }

// GoString gives "provider.Provider".
func (p Provider) GoString() string { return p.String() }

// Format gives "provider.Provider" for every verb and flag.
func (p Provider) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, p.String()) }

// LogValue gives "provider.Provider" in log/slog.
func (p Provider) LogValue() slog.Value { return slog.StringValue(p.String()) }

// state is what a Provider holds.
type state struct {
	mu       sync.Mutex
	cfg      Config
	lim      Limits
	routes   map[string]route
	address  string       // Config.Address, normalised (3.1), or ""
	allowed  []string     // Config.Allowed, normalised, or nil
	q        *auditQueue  // nil when there is no Auditor
	idle     refusals     // the refusal bookkeeping while no window is open
	id       kit.Identity // this tool's current identity key
	old      []*oldKey    // earlier identity keys still kept
	gen      uint64       // this tool's generation (6.7)
	records  map[kit.PairID]*record
	win      *window
	pending  map[kit.KeyID]*pending
	live     map[[kit.SidLen]byte]*session
	failures *limiter
	epoch    uint64 // the window epoch: up by one when a window opens or closes (4.3)
	nonces   kit.NonceCache
	daily    map[kit.PairID]*dayCount
	day      int64
	frozen   atomic.Bool // an unsettled write: deny all suite access (unsettled.go)
	resyncAt time.Time   // the next read-back try while frozen
	tried    [32]byte    // the SHA-256 of the records plaintext last handed to Save
	intent   *intent     // while frozen: the change the unsettled write tried to make
}

// oldKey is an earlier identity key, kept sealed until until.
type oldKey struct {
	id    kit.Identity
	until time.Time
	why   string // whyRotated or whyDisconnected
}

const (
	whyRotated      = "rotated"
	whyDisconnected = "disconnected"
)

// Errors New returns, each a fixed text.
var (
	ErrNoStore      = errors.New("pairing has no records store")
	ErrSelf         = errors.New("this tool's name, software or version is not printable text within its limits")
	ErrIdentity     = errors.New("the pairing identity key does not open: it is damaged or was sealed with another master key. Pairing stays off; it never makes a new key over one it cannot open")
	ErrNoIdentity   = errors.New("the pairing records hold pairs but no identity key. Pairing stays off; restore the records file or move it aside")
	ErrRecords      = errors.New("the pairing records do not read back: pairing stays off until the file is restored or moved aside")
	ErrOfferedShape = errors.New("an offered bundle is not [a-z0-9-]{1,32} with a version, once each")
	ErrAddressSet   = errors.New("the address setting must be http:// or https://, a host and an optional port, and nothing else")
	ErrView         = errors.New("a view is not a canonical suite path with GET or POST, a handler and a bundle this version offers, routed once")
	ErrNonceCap     = errors.New("the nonce cache must hold 1,024 to 65,536 nonces per key (0 is 1,024): pairing stays off")
)

// New loads the records (or starts empty, making and sealing a new
// identity key) and returns the Provider. It refuses, with a named error,
// a sealed identity key it cannot open, records without a key, or records
// that do not read back; it never makes a new key in their place (6.7).
// A nonce cache per key outside 1,024 to 65,536 is refused (ErrNonceCap).
func New(cfg Config) (*Provider, error) {
	if cfg.Store == nil {
		return nil, ErrNoStore
	}
	if !printable(cfg.Name, kit.MaxName) || !printable(cfg.Software, kit.MaxSoftware) || !printable(cfg.Version, kit.MaxSoftware) {
		return nil, ErrSelf
	}
	if _, err := kit.JoinBundleVersions(cfg.Offered); err != nil {
		return nil, ErrOfferedShape
	}
	address := ""
	if cfg.Address != "" {
		a, err := normalizeAddress(cfg.Address)
		if err != nil {
			return nil, ErrAddressSet
		}
		address = a
	}
	allowed, err := normalizeAllowed(cfg.Allowed)
	if err != nil {
		return nil, err
	}
	switch {
	case len(allowed) == 0:
	case address == "":
		address = allowed[0]
	case !slices.Contains(allowed, address):
		return nil, ErrAddressSet
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Started.IsZero() {
		cfg.Started = cfg.Now()
	}
	lim := cfg.Limits
	if lim == (Limits{}) {
		lim = DefaultLimits()
	}
	nonces, err := kit.NewNonceCache(lim.NoncesPerKey)
	if err != nil {
		return nil, ErrNonceCap // 13.3: the kit refused the cap; its zero cache would refuse every request
	}
	st := &state{cfg: cfg, lim: lim, address: address, allowed: allowed, records: map[kit.PairID]*record{}, pending: map[kit.KeyID]*pending{},
		live: map[[kit.SidLen]byte]*session{}, failures: newLimiter(), nonces: nonces,
		daily: map[kit.PairID]*dayCount{}, idle: newRefusals()}
	if cfg.Audit != nil {
		st.q = newAuditQueue(cfg.Audit, cfg.Now)
	}
	routes, err := st.routeTable()
	if err != nil {
		return nil, err
	}
	st.routes = routes
	if err := st.load(); err != nil {
		return nil, err
	}
	return &Provider{&st}, nil
}

func (p *Provider) state() *state { return *p.secrets }

// FlushAudit waits until every audit record queued so far has reached
// the Auditor; the wiring calls it at shutdown. Never call it from Audit.
func (p *Provider) FlushAudit() {
	if q := p.state().q; q != nil {
		q.flush()
	}
}

// lock takes the provider's lock and runs the clock's housekeeping first:
// expired windows, sessions, pending requests and first-use records.
func (st *state) lock() time.Time {
	st.mu.Lock()
	now := st.cfg.Now()
	st.resync(now)
	st.sweep(now)
	return now
}

// lockServe takes the lock for a suite request, as lock does, and reports
// whether the request may be served: false while frozen (P2-3, R12-1). The
// guard's own frozen check runs before the lock, so a freeze that began
// while the request waited for it is seen only here; every suite handler
// decides with this, under the lock it then serves under, before any
// authorization decision or answer. The caller unlocks either way.
func (st *state) lockServe() (time.Time, bool) {
	now := st.lock()
	return now, !st.frozen.Load()
}

// audit queues a record for the Auditor; it never waits for it.
func (st *state) audit(e Event) {
	if st.q == nil {
		return
	}
	if e.At.IsZero() {
		e.At = st.cfg.Now().UTC()
	}
	st.q.push(e)
}

// trusted reports a listed reverse proxy, as internal/server does.
func (st *state) trusted(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range st.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
