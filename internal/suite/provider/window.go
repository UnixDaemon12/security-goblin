package provider

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
)

// Errors OpenWindowUI and OpenWindowCLI return, each a fixed text. They
// name only what exists: windows are opened and allowed at Settings >
// Pairing in the web UI; the "aegis pair" command is offline and only
// lists, revokes and resumes (list, revoke <pair-id>, resume <pair-id>,
// disconnect-all --yes).
var (
	ErrNeedsHTTPS = errors.New("pairing needs this page over HTTPS: reach Security Goblin through HTTPS (its own certificate, or a TLS proxy listed in AEGIS_TRUSTED_PROXIES), then open the window at Settings > Pairing")
	ErrLockdown   = errors.New("under UI lockdown (AEGIS_UI_LOCKDOWN) a pairing window cannot be opened or allowed: Settings > Pairing can still deny and revoke, and aegis pair (offline: list, revoke <pair-id>, resume <pair-id>, disconnect-all --yes) still works; turn lockdown off to pair")
	ErrNoAddress  = errors.New("give the address the other tool will use (the Address field at Settings > Pairing)")
	ErrAddress    = errors.New("the address the other tool will use must be http:// or https://, a host and an optional port, and nothing else")
	ErrOnlyFrom   = errors.New("only accept from must be one IP address or a CIDR range")
	ErrWindowOpen = errors.New("a pairing window is already open; close it first")
)

// window is the one open pairing window (section 2).
type window struct {
	code      kit.Code
	authority string       // the allowed authority, normalised (3.1)
	onlyFrom  netip.Prefix // optional; the zero Prefix allows any source
	opened    time.Time
	expires   time.Time
	gates     map[[32]byte]bool // every accepted gate (3.2 check 3)
	proven    int               // proven starts (3.2 check 5)
	finished  kit.KeyID         // the key that completed a valid finish (3.7)
	hasDone   bool
	log       refusals
	serial    uint64 // the epoch it opened in, which its pending requests carry
}

// refusals is what one window epoch keeps of refused pre-trust requests
// (2, 9): the bounded list the window page shows, the per-address counts
// written when the window closes, and whether Needs you was raised for a
// failure. While no window is open the same bookkeeping goes to an idle
// log that nothing shows, so a failing start does the same work with or
// without a window (3.2, 4.2, 4.3).
type refusals struct {
	list      []Refused
	more      int                // refused requests beyond the list
	counts    map[netip.Addr]int // pre-trust refusals per address (9)
	countMore int                // refusals from addresses beyond the cap
	warned    bool
}

func newRefusals() refusals { return refusals{counts: map[netip.Addr]int{}} }

// refusals is the log of the open window, or the idle log.
func (st *state) refusals() *refusals {
	if st.win != nil {
		return &st.win.log
	}
	return &st.idle
}

// OpenRequest is what the window page hands OpenWindowUI, after it
// checked the password and the CSRF token, or the admin socket hands
// OpenWindowCLI, after it checked the peer.
type OpenRequest struct {
	// Address is "the address the other tool will use",
	// scheme://host[:port]. Empty means the address setting
	// (Config.Address); without it, the page's DefaultAddress from the
	// UI, and ErrNoAddress from the CLI path.
	Address string
	// OnlyFrom optionally takes starts and finishes from one IP address
	// or CIDR range only; others get the unknown-path answer.
	OnlyFrom string
}

// Opened is a new window: the code, shown exactly once (section 1), the
// allowed authority and the absolute expiry ("valid until 14:32"). The
// caller renders the code once with Cache-Control: no-store, or prints it
// on the CLI's terminal, and then erases it (Code.Erase). It prints as
// "provider.Opened" for every fmt verb and in log/slog.
type Opened struct {
	Code      kit.Code
	Authority string
	Expires   time.Time
}

// String gives "provider.Opened".
func (Opened) String() string { return "provider.Opened" }

// GoString gives "provider.Opened".
func (o Opened) GoString() string { return o.String() }

// Format gives "provider.Opened" for every verb and flag.
func (o Opened) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, o.String()) }

// LogValue gives "provider.Opened" in log/slog.
func (o Opened) LogValue() slog.Value { return slog.StringValue(o.String()) }

// WindowView is what the open-window page shows: never the code.
type WindowView struct {
	Authority    string
	OnlyFrom     string
	Opened       time.Time
	Expires      time.Time
	ProvenStarts int
	Refused      []Refused // newest last, at most Limits.Refused
	RefusedMore  int       // refused requests beyond the list
}

// Refused is one refused pre-trust request, for the window page (2): its
// reason, the client address, and as diagnostics only the Host,
// X-Forwarded-Host and X-Forwarded-Proto that arrived (printable ASCII,
// at most 128 bytes each, the page escapes them like any remote text).
type Refused struct {
	At             time.Time
	Reason         string
	Addr           string
	ViaProxy       string // an untrusted proxy that forwarded it: "client unknown: add it to trusted proxies"
	Host           string
	ForwardedHost  string
	ForwardedProto string
}

// Refusal reasons the window page shows (fixed texts).
const (
	refusedBrowser   = "sent browser headers"
	refusedBody      = "did not send a pairing request"
	refusedGate      = "did not prove the code"
	refusedReplay    = "replayed a start"
	refusedAuthority = "dialled another address than the window's"
	refusedOnlyFrom  = "came from outside the only-accept address"
	refusedFull      = "found every session slot taken"
	refusedCap       = "used the code more times than allowed"
	refusedLimited   = "failed too often from this address"
	refusedFinish    = "sent a finish that failed"
	refusedTwice     = "finished with a second key"
)

// OpenWindowUI opens the tool's one pairing window for 10 minutes from
// the web UI (section 2): r is the password-confirmed POST. It needs
// HTTPS (no loopback exception) and no lockdown, and it refuses a nil r
// rather than take the call for the CLI's. It returns the new code,
// which nothing shows again.
func (p *Provider) OpenWindowUI(r *http.Request, req OpenRequest) (Opened, error) {
	if r == nil {
		return Opened{}, ErrVia
	}
	return p.openWindow(ViaUI, r, req)
}

// OpenWindowCLI opens the window for a local admin channel (an admin
// socket, not built yet: no command calls it in this version), after
// that channel checked its peer: allowed under lockdown, and it needs the
// address (given, or the setting).
func (p *Provider) OpenWindowCLI(req OpenRequest) (Opened, error) {
	return p.openWindow(ViaCLI, nil, req)
}

func (p *Provider) openWindow(via Via, ui *http.Request, req OpenRequest) (Opened, error) {
	st := p.state()
	now := st.lock()
	defer st.mu.Unlock()
	if via == ViaUI {
		if st.cfg.Lockdown {
			return Opened{}, ErrLockdown
		}
		if !st.effectiveHTTPS(ui) {
			return Opened{}, ErrNeedsHTTPS
		}
	}
	address := req.Address
	switch {
	case address != "":
	case st.address != "":
		address = st.address
	case via == ViaUI:
		var err error
		if address, err = st.defaultAddress(ui); err != nil {
			return Opened{}, err
		}
	default:
		return Opened{}, ErrNoAddress
	}
	authority, err := normalizeAddress(address)
	if err != nil {
		return Opened{}, err
	}
	if len(st.allowed) > 0 && !slices.Contains(st.allowed, authority) {
		return Opened{}, ErrNotAllowed
	}
	var only netip.Prefix
	if req.OnlyFrom != "" {
		if only, err = parseOnlyFrom(req.OnlyFrom); err != nil {
			return Opened{}, err
		}
	}
	if st.win != nil {
		return Opened{}, ErrWindowOpen
	}
	code := kit.NewCode()
	st.win = &window{code: code, authority: authority, onlyFrom: only, opened: now, expires: now.Add(st.lim.Window),
		gates: map[[32]byte]bool{}, log: newRefusals(), serial: st.epoch}
	st.epoch++
	st.idle = newRefusals()
	shown, err := kit.ParseCode(code.Text())
	if err != nil {
		st.closeWindow(now, "closed")
		return Opened{}, ErrAddress
	}
	st.audit(Event{Kind: KindWindowOpen, Reason: via.String()})
	return Opened{Code: shown, Authority: authority, Expires: st.win.expires}, nil
}

// DefaultAddress is the address the window page prefills (section 2):
// the address setting when it is set; otherwise the browser's effective
// scheme and host, the port from that host or the scheme's default,
// normalised (3.1).
func (p *Provider) DefaultAddress(r *http.Request) (string, error) {
	st := p.state()
	if st.address != "" {
		return st.address, nil
	}
	return st.defaultAddress(r)
}

func (st *state) defaultAddress(r *http.Request) (string, error) {
	scheme := "http"
	if st.effectiveHTTPS(r) {
		scheme = "https"
	}
	a, err := kit.NormalizeAuthority(scheme, st.effectiveHost(r))
	if err != nil {
		return "", ErrAddress
	}
	return a, nil
}

// normalizeAddress turns scheme://host[:port] into the normalised
// authority, or refuses it.
func normalizeAddress(s string) (string, error) {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return "", ErrAddress
	}
	a, err := kit.NormalizeAuthority(scheme, rest)
	if err != nil {
		return "", ErrAddress
	}
	return a, nil
}

// parseOnlyFrom reads one IP address or a CIDR range.
func parseOnlyFrom(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return netip.Prefix{}, ErrOnlyFrom
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, ErrOnlyFrom
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// CloseWindow closes the open window, as the admin's Close does: the code
// is erased, live sessions end, and the window's pending requests are
// denied. Requests left from an earlier window keep their own lifetime.
func (p *Provider) CloseWindow() {
	st := p.state()
	now := st.lock()
	defer st.mu.Unlock()
	if st.win == nil {
		return
	}
	for _, pe := range st.pending {
		if pe.outcome == outcomePending && st.fromOpenWindow(pe) {
			st.resolve(pe, outcomeDenied, "")
		}
	}
	st.closeWindow(now, "closed")
}

// Window is the open window's view, and false when none is open.
func (p *Provider) Window() (WindowView, bool) {
	st := p.state()
	st.lock()
	defer st.mu.Unlock()
	w := st.win
	if w == nil {
		return WindowView{}, false
	}
	v := WindowView{Authority: w.authority, Opened: w.opened, Expires: w.expires, ProvenStarts: w.proven,
		Refused: append([]Refused(nil), w.log.list...), RefusedMore: w.log.more}
	if w.onlyFrom.IsValid() {
		v.OnlyFrom = w.onlyFrom.String()
	}
	return v, true
}

// closeWindow erases the code, ends the window's sessions and writes the
// pre-trust counters to the audit (9). Pending requests stay until their
// own lifetime ends, unless the caller resolved them.
func (st *state) closeWindow(now time.Time, why string) {
	w := st.win
	if w == nil {
		return
	}
	w.code.Erase()
	for h, s := range st.live {
		s.eph.Erase()
		delete(st.live, h)
	}
	st.win = nil
	st.epoch++
	st.idle = newRefusals()
	st.audit(Event{Kind: KindWindowClose, Reason: why})
	if len(w.log.counts) > 0 {
		e := Event{Kind: KindPreTrustRefused, Overflow: w.log.countMore}
		for _, c := range sortedAddrs(w.log.counts) {
			if len(e.Counts) >= st.lim.Refused {
				e.Overflow++
				continue
			}
			e.Counts = append(e.Counts, c)
		}
		st.audit(e)
	}
}

// sortedAddrs is the counts, most refused first (then by address), so
// the record keeps the busiest addresses and is the same for the same
// counts.
func sortedAddrs(m map[netip.Addr]int) []AddrCount {
	out := make([]AddrCount, 0, len(m))
	for a, n := range m {
		out = append(out, AddrCount{Addr: a.String(), Refused: n})
	}
	slices.SortFunc(out, func(a, b AddrCount) int {
		if a.Refused != b.Refused {
			return b.Refused - a.Refused
		}
		return strings.Compare(a.Addr, b.Addr)
	})
	return out
}

// refuse lists a refused pre-trust request and counts it against its
// address: on the open window's page, or in the idle log while no window
// is open. The work is the same either way, and the same whether the
// list is full or not: the entry is built every time.
func (st *state) refuse(r *http.Request, reason string, now time.Time) {
	log := st.refusals()
	a := st.clientAddr(r)
	if _, ok := log.counts[a]; ok || len(log.counts) < maxLimited {
		log.counts[a]++
	} else {
		log.countMore++
	}
	e := Refused{At: now.UTC(), Reason: reason, Addr: a.String(), Host: diag(r.Host),
		ForwardedHost: diag(r.Header.Values("X-Forwarded-Host")...), ForwardedProto: diag(r.Header.Values("X-Forwarded-Proto")...)}
	if st.viaUntrusted(r) {
		e.ViaProxy = "via proxy " + peer(r).String() + " (client unknown: add it to trusted proxies)"
	}
	if len(log.list) >= st.lim.Refused {
		log.more++
		return
	}
	log.list = append(log.list, e)
}

// maxDiag is how much of a diagnostic header is read and kept.
const maxDiag = 128

// diag keeps the printable ASCII of a diagnostic header's values, joined
// by ", ". It reads at most 128 bytes of them, whatever their length, so
// a long header costs nothing more.
func diag(vals ...string) string {
	var buf [maxDiag]byte
	n, read := 0, 0
	keep := func(s string) bool {
		for i := 0; i < len(s); i++ {
			if read == maxDiag {
				return false
			}
			read++
			if c := s[i]; c >= 0x20 && c < 0x7f {
				buf[n] = c
				n++
			}
		}
		return true
	}
	for i, v := range vals {
		if (i > 0 && !keep(", ")) || !keep(v) {
			break
		}
	}
	return string(buf[:n])
}
