package provider

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
	"github.com/UnixDaemon12/security-goblin/internal/suite/hidden"
)

// Errors Allow returns, each a fixed text.
var (
	ErrWrongWords     = errors.New("those are not the three words the other tool shows; type them again")
	ErrWordsCancelled = errors.New("the words did not match three times, so the pairing is cancelled and the window closed; someone may have the code")
	ErrChoice         = errors.New("this name or key is already paired: choose Replace the existing pairing, or Add as a second instance")
	ErrNotOffered     = errors.New("a ticked bundle is not offered by this version")
	ErrNoPair         = errors.New("no pairing has that pair ID")
)

// Via says where a call came from: the web UI, which lockdown refuses and
// which needs HTTPS to open a window, or the CLI over the admin socket.
// The zero value is refused, so a caller that forgets to say is never
// taken for the CLI.
type Via int

// Where a call came from.
const (
	viaUnset Via = iota
	ViaUI
	ViaCLI
)

// String gives "ui", "cli" or "unset", for the audit.
func (v Via) String() string {
	switch v {
	case ViaUI:
		return "ui"
	case ViaCLI:
		return "cli"
	}
	return "unset"
}

// ErrVia: the call did not say where it came from (a programming error in
// the caller, refused rather than guessed).
var ErrVia = errors.New("the caller did not say whether this came from the web UI or the CLI")

// maxStrikes is how many wrong word entries cancel a pairing (3.6).
const maxStrikes = 3

// Choice is the replace-or-second-instance choice (3.7).
type Choice int

// The choices.
const (
	ChoiceNone    Choice = iota // nothing chosen
	ChoiceReplace               // retire the existing pair IDs (the default)
	ChoiceSecond                // add as a second instance
)

// PendingView is what the Allow screen and `pairs show` show for a pending
// request (3.7): never the three words this tool checks.
type PendingView struct {
	Fingerprint    string // the consumer key's fingerprint, grouped by four
	ShortID        string
	Name           string // self-declared; the page escapes it, the CLI strips control characters
	Software       string
	Version        string
	Source         string // the source address (section 5), or "via proxy …" when the client is unknown
	Authority      string // the address it dialled: its window's authority (section 2)
	ProvenStarts   int
	Bundles        []BundleChoice
	Words          [3]string // this tool's own three words, to show
	Conflicts      []PairView
	RevokedBefore  time.Time // when this key was revoked here, or zero
	ReplaceDefault bool      // preselect Replace (not when the key was revoked here)
	Expires        time.Time
	Outcome        string // pending, allowed, denied or cancelled
	Reason         string // why cancelled
}

// String gives "provider.PendingView": it holds this tool's three words.
func (PendingView) String() string { return "provider.PendingView" }

// GoString gives "provider.PendingView".
func (a PendingView) GoString() string { return a.String() }

// Format gives "provider.PendingView" for every verb and flag.
func (a PendingView) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, a.String()) }

// LogValue gives "provider.PendingView" in log/slog.
func (a PendingView) LogValue() slog.Value { return slog.StringValue(a.String()) }

// BundleChoice is one requested bundle: offered ones get a ticked box,
// the others show as "not offered by this version".
type BundleChoice struct {
	Name    string
	Offered bool
	Version uint64
}

// AllowRequest is Allow's input, after the caller checked the password and
// the CSRF token (the page) or took the words from the terminal (the CLI,
// never from an argument). The typed words are a hidden.Text, and the
// request prints as "provider.AllowRequest" for every fmt verb and in
// log/slog.
type AllowRequest struct {
	ID       string      // the consumer key's fingerprint (26 characters) or short ID
	Words    hidden.Text // the consumer's three words, as typed
	Bundles  []string    // the ticked bundles
	Choice   Choice      // required when the name or key is already paired
	OnlyFrom []string    // optional "only accept this pairing from" addresses or CIDRs
	Via      Via         // ViaUI (refused under lockdown) or ViaCLI; required
}

// String gives "provider.AllowRequest".
func (AllowRequest) String() string { return "provider.AllowRequest" }

// GoString gives "provider.AllowRequest".
func (a AllowRequest) GoString() string { return a.String() }

// Format gives "provider.AllowRequest" for every verb and flag.
func (a AllowRequest) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, a.String()) }

// LogValue gives "provider.AllowRequest" in log/slog.
func (a AllowRequest) LogValue() slog.Value { return slog.StringValue(a.String()) }

// PairView is one pair record, for Paired tools and `pairs`.
type PairView struct {
	PairID      string // the pair ID in base32, 26 characters
	Short       string // its first 8 characters
	Fingerprint string // the consumer's current key, grouped
	ShortID     string
	Name        string
	Software    string
	Version     string
	State       string
	EpochC      uint64
	EpochP      uint64
	Grants      []string // name=version
	OnlyFrom    []string
	Allowed     time.Time
	LastSeen    time.Time
	ReplacedBy  string // the new pairing's fingerprint, when replaced
}

// Pending lists the pending requests for the Allow screen.
func (p *Provider) Pending() []PendingView {
	st := p.state()
	st.lock()
	defer st.mu.Unlock()
	var out []PendingView
	for k, pe := range st.pending {
		out = append(out, st.pendingView(k, pe))
	}
	slices.SortFunc(out, func(a, b PendingView) int { return a.provedCmp(b) })
	return out
}

func (a PendingView) provedCmp(b PendingView) int {
	if c := a.Expires.Compare(b.Expires); c != 0 {
		return c
	}
	return strings.Compare(a.Fingerprint, b.Fingerprint)
}

func (st *state) pendingView(k kit.KeyID, pe *pending) PendingView {
	v := PendingView{Fingerprint: k.Grouped(), ShortID: k.ShortID(), Name: pe.name, Software: pe.software, Version: pe.version,
		Source: pe.addr.String(), Authority: pe.auth, ProvenStarts: pe.proven, Words: pe.ours, Expires: pe.until, Outcome: pe.outcome, Reason: pe.reason}
	if pe.viaProxy.IsValid() {
		v.Source = "via proxy " + pe.viaProxy.String() + " (client unknown: add it to trusted proxies)"
	}
	for _, b := range pe.bundles {
		c := BundleChoice{Name: b}
		if ver, ok := st.offered(b); ok {
			c.Offered, c.Version = true, ver
		}
		v.Bundles = append(v.Bundles, c)
	}
	for _, r := range st.conflicts(pe.name, k) {
		v.Conflicts = append(v.Conflicts, st.pairView(r))
	}
	v.RevokedBefore = st.revokedAt(k)
	v.ReplaceDefault = v.RevokedBefore.IsZero()
	return v
}

func (st *state) offered(name string) (uint64, bool) {
	for _, b := range st.cfg.Offered {
		if b.Name == name {
			return b.Version, true
		}
	}
	return 0, false
}

// conflicts are the live records with the same self-declared name or
// the same current key (3.7).
func (st *state) conflicts(name string, k kit.KeyID) []*record {
	var out []*record
	for _, r := range st.sortedRecords() {
		if r.state == stateRevoked || r.state == stateReplaced {
			continue
		}
		if r.name == name || r.consumer.ID().Equal(k) {
			out = append(out, r)
		}
	}
	return out
}

// revokedAt is when a record that had this key was revoked here, the
// latest, or zero.
func (st *state) revokedAt(k kit.KeyID) time.Time {
	var at time.Time
	for _, r := range st.records {
		if r.state == stateRevoked && r.had(k) && r.ended.After(at) {
			at = r.ended
		}
	}
	return at
}

// Allow grants a pending request (3.7): the consumer's three words typed
// right (three wrong entries cancel everything in that request's window,
// and close the window when it is the open one), the ticked
// bundles that this version offers, and, when the name or key is already
// paired, Replace or Add as a second instance. It makes the pair record,
// awaiting first use with both epochs at 1, and writes it durably before
// status can say "allowed"; then the window closes and its code is erased.
func (p *Provider) Allow(req AllowRequest) (PairView, error) {
	st := p.state()
	now := st.lock()
	defer st.mu.Unlock()
	switch {
	case req.Via != ViaUI && req.Via != ViaCLI:
		return PairView{}, ErrVia
	case req.Via == ViaUI && st.cfg.Lockdown:
		return PairView{}, ErrLockdown
	}
	k, pe := st.find(req.ID)
	if pe == nil || pe.outcome != outcomePending {
		return PairView{}, ErrNoPending
	}
	if !kit.MatchWords(req.Words.Value(), pe.theirs) {
		pe.strikes++
		if pe.strikes < maxStrikes {
			return PairView{}, ErrWrongWords
		}
		st.cancelWindow(pe.window, reasonWords)
		st.audit(Event{Kind: KindWordsMismatch, Fingerprint: k.Grouped(), Name: pe.name, NeedsYou: NeedsWords})
		if st.fromOpenWindow(pe) {
			st.closeWindow(now, "words")
		}
		return PairView{}, ErrWordsCancelled
	}
	var grants []kit.BundleVersion
	for _, b := range req.Bundles {
		ver, ok := st.offered(b)
		if !ok || !slices.Contains(pe.bundles, b) {
			return PairView{}, ErrNotOffered
		}
		grants = append(grants, kit.BundleVersion{Name: b, Version: ver})
	}
	if _, err := kit.JoinBundleVersions(grants); err != nil {
		return PairView{}, ErrNotOffered
	}
	var only []netip.Prefix
	for _, s := range req.OnlyFrom {
		pf, err := parseOnlyFrom(s)
		if err != nil {
			return PairView{}, ErrOnlyFrom
		}
		only = append(only, pf)
	}
	clash := st.conflicts(pe.name, k)
	if len(clash) > 0 && req.Choice != ChoiceReplace && req.Choice != ChoiceSecond {
		return PairView{}, ErrChoice
	}
	rec := &record{state: stateAwaiting, allowed: now, name: pe.name, software: pe.software, version: pe.version, tls: pe.tls,
		consumer: pe.consumer, past: []kit.PublicKey{pe.consumer}, epochC: 1, epochP: 1, grants: grants, onlyFrom: only, lastSeen: now}
	for {
		_, _ = rand.Read(rec.pair[:]) // never fails: crypto/rand crashes the program instead
		if st.records[rec.pair] == nil {
			break
		}
	}
	type was struct {
		r     *record
		state string
	}
	var retired []was
	if req.Choice == ChoiceReplace {
		for _, r := range clash {
			retired = append(retired, was{r, r.state})
			r.state, r.replacedBy, r.ended = stateReplaced, k, now
		}
	}
	st.records[rec.pair] = rec
	st.gen++
	if err := st.save(); err != nil {
		delete(st.records, rec.pair)
		st.gen--
		for _, w := range retired {
			w.r.state, w.r.replacedBy, w.r.ended = w.state, kit.KeyID{}, time.Time{}
		}
		return PairView{}, err
	}
	for _, w := range retired {
		st.audit(Event{Kind: KindReplaced, Pair: shortPair(w.r.pair), Fingerprint: w.r.consumer.ID().Grouped(), Name: w.r.name})
	}
	pe.pair = rec.pair
	st.resolve(pe, outcomeAllowed, "")
	st.audit(Event{Kind: KindAllow, Pair: shortPair(rec.pair), Fingerprint: k.Grouped(), Name: pe.name, Reason: req.Via.String()})
	if st.fromOpenWindow(pe) {
		st.closeWindow(now, "allow")
	}
	return st.pairView(rec), nil
}

// shortPair is a pair ID's short form.
func shortPair(p kit.PairID) string { return kit.KeyID(p).ShortID() }

func (st *state) pairView(r *record) PairView {
	v := PairView{PairID: kit.KeyID(r.pair).Fingerprint(), Short: shortPair(r.pair), Fingerprint: r.consumer.ID().Grouped(),
		ShortID: r.consumer.ID().ShortID(), Name: r.name, Software: r.software, Version: r.version, State: r.state,
		EpochC: r.epochC, EpochP: r.epochP, Allowed: r.allowed, LastSeen: r.lastSeen}
	for _, g := range r.grants {
		n, _ := kit.Num(g.Version)
		v.Grants = append(v.Grants, g.Name+"="+string(n))
	}
	for _, o := range r.onlyFrom {
		v.OnlyFrom = append(v.OnlyFrom, o.String())
	}
	if r.state == stateReplaced {
		v.ReplacedBy = r.replacedBy.Grouped()
	}
	return v
}

func (st *state) sortedRecords() []*record {
	out := make([]*record, 0, len(st.records))
	for _, r := range st.records {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b *record) int {
		if c := a.allowed.Compare(b.allowed); c != 0 {
			return c
		}
		return bytes.Compare(a.pair[:], b.pair[:])
	})
	return out
}

// Pairs lists the pair records, oldest first.
func (p *Provider) Pairs() []PairView {
	st := p.state()
	st.lock()
	defer st.mu.Unlock()
	var out []PairView
	for _, r := range st.sortedRecords() {
		out = append(out, st.pairView(r))
	}
	return out
}

// findPair is the record with this pair ID (its 26-character form).
func (st *state) findPair(id string) *record {
	k, err := kit.ParseFingerprint(id)
	if err != nil {
		return nil
	}
	return st.records[kit.PairID(k)]
}
