// Package suite wires Security Goblin's side of homelab/1 suite pairing
// (Queue Goblin's docs/pairing.md, the vendored kit in internal/kit):
// the provider with its records in the sealed vault and the settings
// table, the security-summary view, the HTTP mount for the web server, and
// the admin functions the Settings > Pairing page and the CLI call.
//
// The web server mounts Wrap in front of its own router (4.1: the suite
// guard must see the raw target before any router does). Mounts is the
// same guard as a prefix mount, for a server whose route table can only
// take mounts; it is the weaker form (see Mount).
//
// Every admin function here assumes the caller already checked the
// session, the admin role, the re-entered password and the CSRF token
// (web) or the socket peer (CLI). The UI entry points also refuse a
// request that did not arrive over HTTPS as the provider judges it (no
// loopback exception, AEGIS_ALLOW_HTTP never applies, section 1).
package suite

import (
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
	"github.com/UnixDaemon12/security-goblin/internal/suite/hidden"
	"github.com/UnixDaemon12/security-goblin/internal/suite/pairstore"
	"github.com/UnixDaemon12/security-goblin/internal/suite/provider"
	"github.com/UnixDaemon12/security-goblin/internal/suite/views"
)

// Self names this tool in box_p (3.4).
const (
	SelfName     = "Security Goblin"
	SelfSoftware = "security-goblin"
)

// Config is what the wiring hands New.
type Config struct {
	// Secrets is the sealed vault (*vault.Store), opened with a master key
	// that vault.KeyPath accepted (outside the data directory, 6.7).
	Secrets pairstore.Secrets
	// Settings is the store (store.Store); only GetSetting and PutSetting
	// are used.
	Settings pairstore.Settings
	// Version is this build's version, printable, at most 32 bytes.
	Version string
	// Summary computes security-summary over the store and the engine;
	// nil answers every summary request with a signed 503 "unavailable".
	Summary views.SummarySource
	// Address, Allowed, TrustedProxies, ServedSPKI, Lockdown, Audit, Now
	// and Limits are provider.Config's fields of the same names.
	Address        string
	Allowed        []string
	TrustedProxies []netip.Prefix
	ServedSPKI     func(serverName string) (kit.TLSIdentity, bool)
	Lockdown       bool
	Audit          provider.Auditor
	Now            func() time.Time
	Started        time.Time
	Limits         provider.Limits
}

// Service is Security Goblin's suite provider side.
type Service struct {
	p *provider.Provider
}

// New opens the records store and the provider. It fails closed with the
// provider's and pairstore's named errors; the wiring then runs without
// suite links and says why once.
func New(cfg Config) (*Service, error) {
	recs, err := pairstore.Open(cfg.Secrets, cfg.Settings)
	if err != nil {
		return nil, err
	}
	p, err := provider.New(provider.Config{
		Store: recs, Name: SelfName, Software: SelfSoftware, Version: cfg.Version,
		Offered: views.Offered(), Views: []provider.View{views.SummaryView(cfg.Summary)},
		Address: cfg.Address, Allowed: cfg.Allowed, TrustedProxies: cfg.TrustedProxies, ServedSPKI: cfg.ServedSPKI,
		Lockdown: cfg.Lockdown, Audit: cfg.Audit, Now: cfg.Now, Started: cfg.Started, Limits: cfg.Limits,
	})
	if err != nil {
		return nil, err
	}
	return &Service{p: p}, nil
}

// RecordsFrozen reports that the provider refuses all suite access after a
// records write whose outcome is unknown (P2-3), until the records read
// back. s may be nil (pairing off): not frozen.
func (s *Service) RecordsFrozen() bool { return s != nil && s.p.RecordsFrozen() }

// Provider is the underlying provider, for the CLI and tests.
func (s *Service) Provider() *provider.Provider { return s.p }

// Wrap is the suite guard in front of next (4.1): it claims every request
// whose raw target or decoded path starts with /api/suite and passes the
// rest to next untouched. s may be nil (pairing off): every canonical
// suite path is then the unknown path.
func (s *Service) Wrap(next http.Handler) http.Handler {
	var p *provider.Provider
	if s != nil {
		p = s.p
	}
	return provider.Guard(p, next)
}

// Mount is one handler the web server mounts under Prefix. The server
// must hand it every request whose escaped path starts with Prefix,
// before any cleaning or redirecting; a router that cleans paths or
// answers 301 first breaks 4.1's guarantees, so Wrap is preferred.
type Mount struct {
	Prefix  string
	Handler http.Handler
}

// Mounts is the guard as one prefix mount: a request it does not claim
// gets the unknown-path answer.
func (s *Service) Mounts() []Mount {
	return []Mount{{Prefix: "/api/suite", Handler: s.Wrap(http.NotFoundHandler())}}
}

// Routes lists every suite route, for the web server's route inventory.
func (s *Service) Routes() []provider.RouteInfo { return s.p.Routes() }

// Claims reports whether the guard claims r, so the server can give it
// its security headers and no other handling.
func Claims(r *http.Request) bool { return provider.Claims(r) }

// Errors of the admin functions beyond the provider's.
var (
	ErrNeedsHTTPS = provider.ErrNeedsHTTPS
	ErrNoRequest  = errors.New("a web UI call must pass its request")
)

// OpenedWindow is a new pairing window: the code, shown exactly once
// (section 1), the address the other tool will use, and the absolute
// expiry. Code is a hidden.Text: it prints as "[hidden]"; the page reads
// Code.Value() once, renders it with Cache-Control: no-store, and drops
// it.
type OpenedWindow struct {
	Code      hidden.Text
	Authority string
	Expires   time.Time
}

// OpenWindow opens the one pairing window from the web UI. r is the
// password-confirmed POST; address is "the address the other tool will
// use" (empty: the setting, else the browser's own address); onlyFrom is
// the optional "only accept from" address or CIDR. No prefix is shown with
// the code: the kit's prefix set is fixed to Queue, Map and Uptime
// Goblin's (GLU, ATL, ORB), so a "SEC" prefix would not parse on any
// consumer.
func (s *Service) OpenWindow(r *http.Request, address, onlyFrom string) (OpenedWindow, error) {
	if r == nil {
		return OpenedWindow{}, ErrNoRequest
	}
	o, err := s.p.OpenWindowUI(r, provider.OpenRequest{Address: address, OnlyFrom: onlyFrom})
	return opened(o, err)
}

// OpenWindowCLI opens the window for the CLI over the admin socket.
func (s *Service) OpenWindowCLI(address, onlyFrom string) (OpenedWindow, error) {
	o, err := s.p.OpenWindowCLI(provider.OpenRequest{Address: address, OnlyFrom: onlyFrom})
	return opened(o, err)
}

func opened(o provider.Opened, err error) (OpenedWindow, error) {
	if err != nil {
		return OpenedWindow{}, err
	}
	text := o.Code.Text()
	o.Code.Erase()
	return OpenedWindow{Code: hidden.New(text), Authority: o.Authority, Expires: o.Expires}, nil
}

// CloseWindow closes the window; its code can never prove a session again.
func (s *Service) CloseWindow() { s.p.CloseWindow() }

// Window is the open window's page content (never the code).
func (s *Service) Window() (provider.WindowView, bool) { return s.p.Window() }

// PendingApprovals lists the pending requests for the Allow screen: each
// with this tool's own three words, never the ones it checks.
func (s *Service) PendingApprovals() []provider.PendingView { return s.p.Pending() }

// Approval is Approve's input: the consumer's fingerprint or short ID, the
// three words the admin typed from the other tool's screen, the ticked
// bundles (nil: every requested bundle this version offers), the
// replace-or-second-instance choice when one is required, and the
// optional "only accept from" list.
type Approval struct {
	ID       string
	Words    hidden.Text
	Bundles  []string
	Choice   provider.Choice
	OnlyFrom []string
}

// Approve allows a pending request from the web UI (3.7). r is the
// password-confirmed POST; it must have arrived over HTTPS.
func (s *Service) Approve(r *http.Request, a Approval) (provider.PairView, error) {
	if r == nil {
		return provider.PairView{}, ErrNoRequest
	}
	if !s.p.SecureUI(r) {
		return provider.PairView{}, ErrNeedsHTTPS
	}
	return s.p.Allow(s.allowRequest(a, provider.ViaUI))
}

// ApproveCLI allows a pending request from the CLI (the words read from
// the terminal, never an argument).
func (s *Service) ApproveCLI(a Approval) (provider.PairView, error) {
	return s.p.Allow(s.allowRequest(a, provider.ViaCLI))
}

func (s *Service) allowRequest(a Approval, via provider.Via) provider.AllowRequest {
	bundles := a.Bundles
	if bundles == nil {
		for _, pv := range s.p.Pending() {
			if pv.ShortID == a.ID || pv.Fingerprint == a.ID || compact(pv.Fingerprint) == a.ID {
				for _, b := range pv.Bundles {
					if b.Offered {
						bundles = append(bundles, b.Name)
					}
				}
			}
		}
	}
	return provider.AllowRequest{ID: a.ID, Words: a.Words, Bundles: bundles, Choice: a.Choice, OnlyFrom: a.OnlyFrom, Via: via}
}

func compact(grouped string) string {
	out := make([]byte, 0, len(grouped))
	for i := 0; i < len(grouped); i++ {
		if grouped[i] != ' ' {
			out = append(out, grouped[i])
		}
	}
	return string(out)
}

// Deny refuses a pending request at once.
func (s *Service) Deny(id string) error { return s.p.Deny(id) }

// Revoke tombstones a pairing (6.6); id is the pair ID's 26-character
// form.
func (s *Service) Revoke(id string) error { return s.p.Revoke(id) }

// List is every pair record, for Paired tools.
func (s *Service) List() []provider.PairView { return s.p.Pairs() }

// DisconnectAll tombstones every record and replaces this tool's identity
// key (6.6).
func (s *Service) DisconnectAll() error { return s.p.DisconnectAll() }

// Resume gives a dormant pairing its access back (6.4).
func (s *Service) Resume(id string) error { return s.p.Resume(id) }

// RotateIdentity rotates this tool's identity key (6.5).
func (s *Service) RotateIdentity() error { return s.p.RotateIdentity() }

// FlushAudit waits for queued audit records; call it at shutdown.
func (s *Service) FlushAudit() { s.p.FlushAudit() }
