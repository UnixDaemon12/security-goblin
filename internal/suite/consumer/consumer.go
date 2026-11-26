// Package consumer is Security Goblin's consumer side of homelab/1 suite
// pairing (Queue Goblin's docs/pairing.md, the vendored internal/kit): it
// pairs with a sibling's provider (start, finish, the check words, a
// signed status), keeps the confirmed links sealed at rest
// (internal/suite/pairstore, the consumer space), and fetches views with
// signed requests and sealed answers, with a bounded cache.
//
// Security Goblin uses it to read Map Goblin graph/impact and Uptime
// Goblin entity-state/maintenance once those providers exist; for now it
// exposes a generic Fetch(view, version). Sibling data is context only:
// callers label it with the provider generation and age, never as proof.
//
// What it implements, by spec section: 1 (the code: parsed and checked
// before any network call, never logged, erased after use), 3.2 to 3.4
// (start with at most one retry when no reply arrived, at most two starts
// per code, finish and the consumer's checks of box_p), 3.5 (CA mode, pin
// mode and D2 plain HTTP decided from its own configuration and the
// connection; checks on every handshake in VerifyConnection; no redirects,
// no compression, no proxy from the environment), 3.6 (words: own three
// shown, the provider's three checked in constant time, three wrong
// entries cancel), 3.8 (stored durably only after the words and a signed
// "allowed"), 3.9 (status with a timeout above 25 s), 6.2 (signed
// requests), 6.3 (the consumer's checks 1 to 4, including the rollback
// check of 6.7), the provider-rotation half of 6.5 (an attached statement
// moves the link to the new key), 6.6 (consumer revoke with retry; a
// verified "revoked" deletes the link, its pin and the peer key).
//
// What it does NOT implement: rotating its own identity key (6.5, the
// consumer half: it never sends rotate; a "rotated-away" answer is treated
// as a key change it did not make, freezes the link and revokes), the pin
// lifecycle's one-shot /identity connection (3.5: a pin mismatch stops the
// link), the descriptor and bundle requests (6.4), the reverse direction
// (3.10), dormant resume, a base path in the provider address, the admin
// socket (7) and the audit records of section 9 (the wiring logs the
// errors it gets). See docs/suite-pairing.md in this repository.
package consumer

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
	"github.com/UnixDaemon12/security-goblin/internal/suite/pairstore"
)

// Config is what the wiring hands New.
type Config struct {
	// Secrets and Settings hold the links (pairstore, consumer space).
	Secrets  pairstore.Secrets
	Settings pairstore.Settings
	// Name, Software and Version go in box_c (3.4).
	Name, Software, Version string
	// OwnTLS is tls_c (3.4): this tool's own TLS identity, for a reverse
	// direction it does not offer yet. The zero value sends "none".
	OwnTLS kit.TLSIdentity
	// RootCAs are the CAs for CA mode; nil is the system pool. An admin CA
	// for suite links is added here.
	RootCAs *x509.CertPool
	// PlainHTTP is D2's "plain HTTP allowed for suite links" list (3.5).
	PlainHTTP []PlainHTTP
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// MaxAge is how long a fetched view is served from the cache; 0 is
	// 60 s, and more than 5 minutes is refused (the summary's staleness).
	MaxAge time.Duration
	// Timeouts; the zero value of each is its default.
	Timeouts Timeouts
}

// Timeouts bound each exchange end to end.
type Timeouts struct {
	Pair   time.Duration // one start or finish: 10 s
	Fetch  time.Duration // one view fetch or revoke: 10 s
	Status time.Duration // one status: 35 s, above the provider's 25 s hold (3.9)
}

// PlainHTTP is one D2 entry: a loopback IP literal or a single-label host
// name (a container name). CIDR, when valid, is the container network's
// range the peer must fall in.
type PlainHTTP struct {
	Host string
	CIDR netip.Prefix
}

// Bounds and defaults.
const (
	defaultMaxAge   = time.Minute
	maxMaxAge       = 5 * time.Minute
	pendingLife     = 10 * time.Minute // 3.8: the pending pairing lives in memory only
	maxPending      = 8
	codeMemory      = 10 * time.Minute // 3.2: hashes of used codes
	maxStartsByCode = 2
	maxCodes        = 64
	maxStrikes      = 3
	maxLinks        = 64
	maxCache        = 256
	maxPairingReply = 8 << 10
)

// Link states.
const (
	StateActive   = "active"
	StateFrozen   = "frozen"
	StateRevoking = "revocation-pending"
)

// TLS modes (3.5).
const (
	ModeCA   = "ca"
	ModePin  = "pin"
	ModeHTTP = "http"
)

// Errors, each a fixed text holding no code, key, body or remote string.
var (
	ErrConfig          = errors.New("the suite consumer is not configured: name, software and version must be printable, the records store set, and the cache age at most 5 minutes")
	ErrPlainHTTPEntry  = errors.New("a plain-HTTP suite entry must be a loopback address or a single-label host name")
	ErrAddress         = errors.New("the provider address must be http:// or https://, a host and an optional port, and nothing else")
	ErrCode            = errors.New("this is not a pairing code: check it for a typo")
	ErrCodeUsed        = errors.New("this code was already used; open a new window on the other tool")
	ErrPlainHTTP       = errors.New("plain HTTP to this address is not allowed: list it in the plain-HTTP suite setting (loopback or a container name only), or use https")
	ErrPeerAddress     = errors.New("the address resolved outside loopback or the private ranges this plain-HTTP entry allows")
	ErrStartRefused    = errors.New("the other tool did not accept the start: the code is wrong or expired, the window is closed, or this address differs from the one the window allows")
	ErrFinishRefused   = errors.New("the other tool refused the finish: start again with a new code")
	ErrReply           = errors.New("the other tool's reply is not a valid pairing reply")
	ErrTLS             = errors.New("the other tool's TLS identity does not match this connection: a proxy hop may be in between; pairing aborted")
	ErrTLSChanged      = errors.New("the other tool presented two different certificates during pairing; pairing aborted")
	ErrNoPending       = errors.New("no pending pairing has that ID (expired after 10 minutes, or cancelled)")
	ErrTooManyPending  = errors.New("too many pairings are under way; finish or cancel one first")
	ErrWrongWords      = errors.New("the words do not match the other tool's screen")
	ErrWordsCancelled  = errors.New("the words did not match three times: someone may have the code. The pairing is cancelled; if you already allowed this on the other tool, revoke it there now")
	ErrPending         = errors.New("the other tool has not allowed this yet")
	ErrDenied          = errors.New("the other tool denied this pairing")
	ErrCancelled       = errors.New("the other tool cancelled this pairing")
	ErrNoLink          = errors.New("no paired tool has that pair ID")
	ErrTooManyLinks    = errors.New("too many paired tools")
	ErrNotRequested    = errors.New("this pairing did not request that view and version")
	ErrLinkState       = errors.New("this pairing is not active (frozen or being revoked): pair again")
	ErrRedirect        = errors.New("the other tool's address redirects: update the address, or exempt the suite paths in the proxy")
	ErrEncoding        = errors.New("the answer is compressed or encoded; suite answers never are (check the proxy)")
	ErrTooLarge        = errors.New("the answer is larger than the suite allows")
	ErrUnsigned        = errors.New("the other tool did not sign the answer: it no longer knows this pairing (it may have replaced its key while this tool was away): pair again")
	ErrUnknownPath     = errors.New("the other tool does not serve that path")
	ErrUnexpected      = errors.New("the other tool gave an answer that is not a suite answer (a sign-in page or a proxy error?)")
	ErrBadAnswer       = errors.New("the signed answer does not verify, is bound elsewhere or is out of shape")
	ErrPinMismatch     = errors.New("the other tool's certificate key changed (pin mismatch): the link is stopped until it is paired again")
	ErrRevoked         = errors.New("the other tool revoked this pairing; it was removed here")
	ErrFrozen          = errors.New("the other tool seems to have been restored from a backup; this pairing is frozen: pair again")
	ErrForeignRotation = errors.New("the other tool reports a key change this tool did not make; the pairing is frozen and being revoked")
	ErrRevokePending   = errors.New("revocation pending: revoke this pairing on the other tool by hand if it stays pending")
	ErrRecords         = errors.New("the suite links do not read back: links stay off until they are restored")
	ErrIdentity        = errors.New("the suite consumer identity key does not open; links stay off (never replaced)")
)

// AnswerError is a signed refusal from the provider: its HTTP status and
// reason code (6.2's codes, or a view's handler code).
type AnswerError struct {
	Status int
	Reason string
}

func (e *AnswerError) Error() string {
	return fmt.Sprintf("the other tool refused: status %d, reason %q", e.Status, e.Reason)
}

// Client is the consumer. It prints as "consumer.Client" for every fmt
// verb and in log/slog and keeps its keys two pointers deep. Its methods
// are safe for concurrent use.
type Client struct{ secrets **state }

// String gives "consumer.Client".
func (Client) String() string { return "consumer.Client" }

// GoString gives "consumer.Client".
func (c Client) GoString() string { return c.String() }

// Format gives "consumer.Client" for every verb and flag.
func (c Client) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// LogValue gives "consumer.Client" in log/slog.
func (c Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

type state struct {
	mu       sync.Mutex
	cfg      Config
	recs     *pairstore.Store
	id       kit.Identity
	gen      uint64
	links    map[kit.PairID]*link
	pending  map[string]*pending
	codes    map[[32]byte]*usedCode
	cache    map[cacheKey]*cached
	clients  map[kit.PairID]*http.Client
	maxAge   time.Duration
	timeouts Timeouts
}

type usedCode struct {
	starts int
	until  time.Time
}

// link is one confirmed pairing where this tool is the consumer.
type link struct {
	pair      kit.PairID
	name      string
	software  string
	version   string
	authority string
	provider  kit.PublicKey
	epochC    uint64
	epochP    uint64
	mode      string
	pin       [32]byte // pin mode only
	bundles   []kit.BundleVersion
	peerGen   uint64    // the highest provider generation seen (6.7)
	peerGenAt time.Time // when it was recorded
	state     string
	confirmed time.Time
}

// New loads the links (or starts empty with a new identity key).
func New(cfg Config) (*Client, error) {
	if !printable(cfg.Name, kit.MaxName) || !printable(cfg.Software, kit.MaxSoftware) || !printable(cfg.Version, kit.MaxSoftware) ||
		cfg.MaxAge < 0 || cfg.MaxAge > maxMaxAge {
		return nil, ErrConfig
	}
	for _, e := range cfg.PlainHTTP {
		if _, _, err := plainEntryKind(e.Host); err != nil {
			return nil, err
		}
	}
	recs, err := pairstore.OpenSpace(cfg.Secrets, cfg.Settings, pairstore.SpaceConsumer)
	if err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.OwnTLS == (kit.TLSIdentity{}) {
		cfg.OwnTLS = kit.TLSNone()
	}
	st := &state{cfg: cfg, recs: recs, links: map[kit.PairID]*link{}, pending: map[string]*pending{},
		codes: map[[32]byte]*usedCode{}, cache: map[cacheKey]*cached{}, clients: map[kit.PairID]*http.Client{},
		maxAge: cfg.MaxAge, timeouts: cfg.Timeouts}
	if st.maxAge == 0 {
		st.maxAge = defaultMaxAge
	}
	if st.timeouts.Pair <= 0 {
		st.timeouts.Pair = 10 * time.Second
	}
	if st.timeouts.Fetch <= 0 {
		st.timeouts.Fetch = 10 * time.Second
	}
	if st.timeouts.Status <= 0 {
		st.timeouts.Status = 35 * time.Second
	}
	if err := st.load(); err != nil {
		return nil, err
	}
	return &Client{&st}, nil
}

func (c *Client) state() *state { return *c.secrets }

// Fingerprint is this tool's consumer key fingerprint, grouped by four.
func (c *Client) Fingerprint() string {
	st := c.state()
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.id.ID().Grouped()
}

// ---- records ----

type disk struct {
	V          int        `json:"v"`
	Generation uint64     `json:"generation"`
	ID         string     `json:"id"`
	Blob       string     `json:"blob"`
	Links      []diskLink `json:"links"`
}

type diskLink struct {
	Pair      string `json:"pair"`
	Name      string `json:"name"`
	Software  string `json:"software"`
	Version   string `json:"version"`
	Authority string `json:"authority"`
	Provider  string `json:"provider"`
	EpochC    uint64 `json:"epoch_c"`
	EpochP    uint64 `json:"epoch_p"`
	Mode      string `json:"mode"`
	Pin       string `json:"pin"`
	Bundles   string `json:"bundles"`
	PeerGen   uint64 `json:"peer_gen"`
	PeerGenAt int64  `json:"peer_gen_at"`
	State     string `json:"state"`
	Confirmed int64  `json:"confirmed"`
}

func (st *state) load() error {
	plain, err := st.recs.Load()
	if err != nil {
		return err
	}
	if plain == nil {
		st.id = kit.NewIdentity()
		return st.save()
	}
	var d disk
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil || d.V != 1 || d.Generation > kit.MaxNumber || len(d.Links) > maxLinks {
		return ErrRecords
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrRecords
	}
	idb, err := kit.ParseB64(d.ID)
	if err != nil || len(idb) != 16 {
		return ErrRecords
	}
	blob, err := kit.ParseB64(d.Blob)
	if err != nil {
		return ErrIdentity
	}
	id, err := st.recs.OpenIdentity(kit.SlotIdentity, kit.KeyID(idb), blob)
	if err != nil {
		return ErrIdentity
	}
	st.id, st.gen = id, d.Generation
	for _, dl := range d.Links {
		l, err := fromDisk(dl)
		if err != nil {
			return err
		}
		if st.links[l.pair] != nil {
			return ErrRecords
		}
		st.links[l.pair] = l
	}
	return nil
}

func fromDisk(d diskLink) (*link, error) {
	l := &link{name: d.Name, software: d.Software, version: d.Version, authority: d.Authority, epochC: d.EpochC, epochP: d.EpochP,
		mode: d.Mode, peerGen: d.PeerGen, state: d.State}
	pb, err := kit.ParseB64(d.Pair)
	if err != nil || len(pb) != 16 {
		return nil, ErrRecords
	}
	copy(l.pair[:], pb)
	kb, err := kit.ParseB64(d.Provider)
	if err != nil {
		return nil, ErrRecords
	}
	if l.provider, err = kit.ParsePublicKey(kb); err != nil {
		return nil, ErrRecords
	}
	if kit.CheckAuthority(d.Authority) != nil || d.EpochC < 1 || d.EpochP < 1 || d.EpochC > kit.MaxNumber || d.EpochP > kit.MaxNumber ||
		d.PeerGen > kit.MaxNumber || !printable(d.Name, kit.MaxName) || !printable(d.Software, kit.MaxSoftware) ||
		!printable(d.Version, kit.MaxSoftware) {
		return nil, ErrRecords
	}
	switch d.State {
	case StateActive, StateFrozen, StateRevoking:
	default:
		return nil, ErrRecords
	}
	scheme := d.Authority[:strings.Index(d.Authority, ":")]
	switch {
	case d.Mode == ModeHTTP && scheme == "http" && d.Pin == "":
	case d.Mode == ModeCA && scheme == "https" && d.Pin == "":
	case d.Mode == ModePin && scheme == "https":
		p, err := kit.ParseB64(d.Pin)
		if err != nil || len(p) != 32 {
			return nil, ErrRecords
		}
		copy(l.pin[:], p)
	default:
		return nil, ErrRecords
	}
	if l.bundles, err = kit.ParseBundleVersions(d.Bundles); err != nil {
		return nil, ErrRecords
	}
	if d.PeerGenAt < 0 || d.Confirmed < 0 {
		return nil, ErrRecords
	}
	l.peerGenAt = time.Unix(0, d.PeerGenAt).UTC()
	l.confirmed = time.Unix(d.Confirmed, 0).UTC()
	return l, nil
}

func (l *link) disk() diskLink {
	d := diskLink{Pair: kit.B64(l.pair[:]), Name: l.name, Software: l.software, Version: l.version, Authority: l.authority,
		Provider: kit.B64(l.provider[:]), EpochC: l.epochC, EpochP: l.epochP, Mode: l.mode, PeerGen: l.peerGen,
		PeerGenAt: l.peerGenAt.UnixNano(), State: l.state, Confirmed: l.confirmed.Unix()}
	if l.mode == ModePin {
		d.Pin = kit.B64(l.pin[:])
	}
	d.Bundles, _ = kit.JoinBundleVersions(l.bundles)
	return d
}

// save writes the whole state durably before any caller acts on it.
func (st *state) save() error {
	blob, err := st.recs.SealIdentity(kit.SlotIdentity, st.id)
	if err != nil {
		return err
	}
	idv := st.id.ID()
	d := disk{V: 1, Generation: st.gen, ID: kit.B64(idv[:]), Blob: kit.B64(blob), Links: []diskLink{}}
	for _, l := range st.sortedLinks() {
		d.Links = append(d.Links, l.disk())
	}
	plain, err := json.Marshal(d)
	if err != nil {
		return ErrRecords
	}
	return st.recs.Save(plain)
}

// change applies f to the state, bumps this tool's generation and saves;
// when the save fails, undo restores what f changed and the error is
// returned (nothing is acted on that was not written).
func (st *state) change(f func(), undo func()) error {
	f()
	was := st.gen
	if st.gen < kit.MaxNumber {
		st.gen++
	}
	if err := st.save(); err != nil {
		st.gen = was
		undo()
		return err
	}
	return nil
}

// tighten applies f, which only removes access (a freeze, a revocation
// pending), bumps the generation and saves. When the save fails the change
// stays in memory (fail closed: a freeze is never undone because it could
// not be written) and the generation is put back, since nothing was
// written; the next successful save writes the state (RC-SUITE-4).
func (st *state) tighten(f func()) error {
	f()
	was := st.gen
	if st.gen < kit.MaxNumber {
		st.gen++
	}
	if err := st.save(); err != nil {
		st.gen = was
		return err
	}
	return nil
}

func (st *state) sortedLinks() []*link {
	out := make([]*link, 0, len(st.links))
	for _, l := range st.links {
		out = append(out, l)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && bytes.Compare(out[j-1].pair[:], out[j].pair[:]) > 0; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// dropLink deletes a link, its pin, the peer key, its cache and its
// client (6.6).
func (st *state) dropLink(l *link) {
	delete(st.links, l.pair)
	for k := range st.cache {
		if k.pair == l.pair {
			delete(st.cache, k)
		}
	}
	if cl := st.clients[l.pair]; cl != nil {
		cl.CloseIdleConnections()
		delete(st.clients, l.pair)
	}
}

// ---- views ----

// LinkView is one paired tool, for the Paired tools page.
type LinkView struct {
	PairID      string // the pair ID's 26-character form
	Name        string // self-declared; the page escapes it
	Software    string
	Version     string
	Fingerprint string // the provider's key, grouped
	Authority   string
	TLSMode     string // ca, pin or http
	Pin         string // pin mode: the SPKI hash, hex grouped
	State       string
	Bundles     []string // name=version
	Confirmed   time.Time
}

func pairText(p kit.PairID) string { return kit.KeyID(p).Fingerprint() }

func parsePair(s string) (kit.PairID, bool) {
	id, err := kit.ParseFingerprint(strings.ToUpper(strings.ReplaceAll(s, " ", "")))
	return kit.PairID(id), err == nil
}

func (l *link) view() LinkView {
	v := LinkView{PairID: pairText(l.pair), Name: l.name, Software: l.software, Version: l.version,
		Fingerprint: l.provider.ID().Grouped(), Authority: l.authority, TLSMode: l.mode, State: l.state, Confirmed: l.confirmed}
	if l.mode == ModePin {
		v.Pin = pinText(l.pin)
	}
	for _, b := range l.bundles {
		s, _ := kit.JoinBundleVersions([]kit.BundleVersion{b})
		v.Bundles = append(v.Bundles, s)
	}
	return v
}

func pinText(p [32]byte) string {
	h := fmt.Sprintf("%X", p[:])
	var b strings.Builder
	for i := 0; i < len(h); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(h[i : i+4])
	}
	return b.String()
}

// Links lists every paired tool.
func (c *Client) Links() []LinkView {
	st := c.state()
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []LinkView
	for _, l := range st.sortedLinks() {
		out = append(out, l.view())
	}
	return out
}

// printable is the kit's text rule (13.2).
func printable(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func codeHash(text string) [32]byte {
	return sha256.Sum256([]byte("security-goblin used code\x00" + text))
}
