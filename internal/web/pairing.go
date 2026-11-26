package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/store"
	"github.com/UnixDaemon12/security-goblin/internal/suite"
	"github.com/UnixDaemon12/security-goblin/internal/suite/hidden"
	"github.com/UnixDaemon12/security-goblin/internal/suite/provider"
)

// Settings > Pairing (admins only): suite pairing with Map Goblin, Uptime
// Goblin and Queue Goblin, where Security Goblin is the provider.
//
// Security properties:
//   - every route is Admin and every POST passes the guard's same-origin
//     and CSRF checks;
//   - opening a window, allowing a request, resuming a held or dormant
//     pairing, revoking, disconnecting all and rotating the identity key
//     need the current password again;
//   - the one-time code is rendered once, in the answer to the POST that
//     opened the window (Cache-Control: no-store), and never again: the
//     page that follows shows the window without it;
//   - the three check words of a pending request, and Allow itself, appear
//     only when the provider judges this request HTTPS (SecureUI): never
//     over plain HTTP, whatever AEGIS_ALLOW_HTTP says;
//   - Allow sends the bundles the admin ticked, never "all": an empty
//     selection is refused rather than read as every requested bundle;
//   - under UI lockdown (AEGIS_UI_LOCKDOWN=1) the page only lists and
//     removes access: Revoke, Deny, Close window and Disconnect all stay
//     (they take access away, as the provider allows under lockdown);
//     opening a window, Allow, Resume and Rotate identity are refused;
//   - names, software, versions and addresses a consumer declared are
//     shown escaped with hidden runes made visible;
//   - provider errors are shown only when they are one of its fixed
//     sentinel texts; anything else is a fixed message.

// PairingDeps is the pairing page's view of the suite provider.
type PairingDeps struct {
	// Service is the running provider; nil means pairing is off, and
	// OffReason says why.
	Service *suite.Service
	// Lockdown is AEGIS_UI_LOCKDOWN=1: the page is read-only except for
	// actions that only remove access.
	Lockdown bool
	// OffReason is a fixed text shown while Service is nil.
	OffReason string
}

// AuditPairingNeedsYou is the audit action under which the serve wiring
// records a provider event's Needs you text (Detail holds the text, one
// of the provider's fixed sentences). The pairing page lists the newest.
const AuditPairingNeedsYou = "suite.needs-you"

// Limits of the pairing forms.
const (
	maxPairAddress  = 256
	maxPairID       = 64
	maxPairWords    = 128
	maxPairBundles  = 16
	pairingNeedsMax = 20
	pairingNeedsAge = 30 * 24 * time.Hour
)

type pairingReveal struct {
	Code      string
	Authority string
	Expires   string
}

type pairingWindow struct {
	Authority    string
	OnlyFrom     string
	Opened       string
	Expires      string
	ProvenStarts int
	Refused      []pairingRefused
	RefusedMore  int
}

type pairingRefused struct {
	At, Reason, Addr, ViaProxy, Host, ForwardedHost, ForwardedProto string
}

type pairingBundle struct {
	Name    string
	Version uint64
	Offered bool
}

type pairingPending struct {
	ID             string // the fingerprint's canonical 26-character form
	ShortID        string
	Fingerprint    string // grouped
	Name           string
	Software       string
	Version        string
	Source         string
	Authority      string
	Words          string // this tool's three words, for the other side to type
	Bundles        []pairingBundle
	Conflicts      []string
	RevokedBefore  string
	ReplaceDefault bool
	Expires        string
}

type pairingPair struct {
	PairID      string
	Short       string
	Name        string
	Software    string
	Version     string
	Fingerprint string
	State       string
	Generation  string
	Grants      []string
	OnlyFrom    []string
	Allowed     string
	LastSeen    string
	ReplacedBy  string
	CanRevoke   bool
	Revoked     bool
	Held        bool // restored from a backup: refused until confirmed or paired again
	CanResume   bool // held or dormant: Resume gives access back
}

type pairingNotice struct {
	At     string
	Target string
	Text   string
}

type pairingData struct {
	On               bool
	Frozen           bool // P2-3: every suite request is refused until the records read back
	OffReason        string
	Lockdown         bool
	Secure           bool
	Reveal           *pairingReveal
	Window           *pairingWindow
	Pending          []pairingPending
	WordsWithheld    int // pending requests not shown because this page is not HTTPS
	Pairs            []pairingPair
	Needs            []pairingNotice
	NeedsUnavailable bool
	Allowed          []string // AEGIS_SUITE_ALLOWED_HOSTS, when set
}

var pairingNotices = map[string]string{
	"closed":     "The pairing window is closed. Its code can no longer be used.",
	"allowed":    "The pairing was allowed. The other tool finishes it when someone confirms there.",
	"denied":     "The pairing request was denied.",
	"revoked":    "The pairing was revoked. The other tool loses access at its next call.",
	"disconnect": "Every pairing was ended and this tool has a new identity key.",
	"rotated":    "This tool's identity key was changed. Paired tools move to it at their next calls.",
	"resumed":    "The pairing was confirmed. The other tool has access again from its next call.",
}

// knownPairingErrors are the provider's and pairstore's fixed error texts
// the page may show as they are. Others become a fixed message.
var knownPairingErrors = []error{
	provider.ErrWrongWords, provider.ErrWordsCancelled, provider.ErrChoice, provider.ErrNotOffered,
	provider.ErrNoPair, provider.ErrNoPending, provider.ErrNoAddress, provider.ErrAddress, provider.ErrOnlyFrom,
	provider.ErrWindowOpen, provider.ErrNotAllowed, provider.ErrRotating, provider.ErrPairingUnderWay,
}

// pairingErrText is what the page says about err.
func pairingErrText(err error) (int, string) {
	switch {
	case errors.Is(err, provider.ErrNeedsHTTPS):
		return http.StatusForbidden, msgPairingHTTPS
	case errors.Is(err, provider.ErrLockdown):
		return http.StatusConflict, msgPairingLockdown
	case errors.Is(err, provider.ErrRecordsFrozen):
		return http.StatusServiceUnavailable, msgPairingFrozen
	}
	for _, k := range knownPairingErrors {
		if errors.Is(err, k) {
			t := k.Error()
			return http.StatusConflict, strings.ToUpper(t[:1]) + t[1:] + "."
		}
	}
	return http.StatusServiceUnavailable, "The pairing records could not be changed. Nothing was changed; see the server log."
}

const (
	msgPairingOff      = "Suite pairing is off."
	msgPairingHTTPS    = "Pairing needs this page over HTTPS: reach Security Goblin through its own certificate, or through a TLS proxy listed in AEGIS_TRUSTED_PROXIES."
	msgPairingLockdown = "Under UI lockdown (AEGIS_UI_LOCKDOWN=1) this page can only list pairings and remove access. To pair, turn lockdown off for the pairing."
	msgPairingFields   = "The form was not complete. Reload the page and try again."
	msgPairingFrozen   = "Suite pairing is frozen: a change to the pairing records could not be confirmed on disk, so every suite request is refused until they read back. Check the disk and the server log; this page clears itself once the records read back."
)

// PairingOffReason says why pairing is off, for the wiring: enabled is
// AEGIS_SUITE=1, started is whether the provider came up.
func PairingOffReason(enabled, started bool) string {
	switch {
	case !enabled:
		return "Pairing is off because AEGIS_SUITE is not set to 1. Set it and restart Security Goblin to pair it with Map Goblin, Uptime Goblin or Queue Goblin."
	case !started:
		return "AEGIS_SUITE is 1, but the pairing provider could not start. Its reason is in the server log; the rest of Security Goblin runs without suite links."
	}
	return ""
}

func (s *Server) pairingView(w http.ResponseWriter, r *http.Request, c *Ctx, status int, errMsg, notice string, reveal *pairingReveal) {
	svc := s.pairing.Service
	d := pairingData{On: svc != nil, OffReason: s.pairing.OffReason, Lockdown: s.pairing.Lockdown, Reveal: reveal}
	if svc == nil && d.OffReason == "" {
		d.OffReason = msgPairingOff
	}
	if svc != nil {
		d.Frozen = svc.RecordsFrozen()
		d.Secure = svc.Provider().SecureUI(r)
		d.Allowed = svc.Provider().Addresses()
		if wv, ok := svc.Window(); ok {
			d.Window = windowView(wv)
		}
		for _, pv := range svc.PendingApprovals() {
			if pv.Outcome != "" && pv.Outcome != "pending" {
				continue
			}
			if !d.Secure {
				d.WordsWithheld++
				continue
			}
			d.Pending = append(d.Pending, pendingView(pv))
		}
		for _, pv := range svc.List() {
			d.Pairs = append(d.Pairs, pairView(pv))
		}
		d.Needs, d.NeedsUnavailable = s.pairingNeeds(r.Context())
	}
	p := s.newPage(r, c, "Suite pairing")
	p.Nav, p.Data, p.Error, p.Notice = "settings", d, errMsg, notice
	if reveal != nil {
		w.Header().Set("Cache-Control", "no-store")
	}
	s.render(w, r, status, "pairing", p)
}

func windowView(wv provider.WindowView) *pairingWindow {
	out := &pairingWindow{Authority: wv.Authority, OnlyFrom: wv.OnlyFrom, Opened: fmtTime(wv.Opened), Expires: fmtTime(wv.Expires),
		ProvenStarts: wv.ProvenStarts, RefusedMore: wv.RefusedMore}
	for i := len(wv.Refused) - 1; i >= 0; i-- { // newest first
		f := wv.Refused[i]
		out.Refused = append(out.Refused, pairingRefused{At: fmtTime(f.At), Reason: f.Reason, Addr: f.Addr, ViaProxy: f.ViaProxy,
			Host: f.Host, ForwardedHost: f.ForwardedHost, ForwardedProto: f.ForwardedProto})
	}
	return out
}

func pendingView(pv provider.PendingView) pairingPending {
	out := pairingPending{ID: compactFingerprint(pv.Fingerprint), ShortID: pv.ShortID, Fingerprint: pv.Fingerprint, Name: pv.Name,
		Software: pv.Software, Version: pv.Version, Source: pv.Source, Authority: pv.Authority,
		Words: pv.Words[0] + " " + pv.Words[1] + " " + pv.Words[2], ReplaceDefault: pv.ReplaceDefault, Expires: fmtTime(pv.Expires)}
	for _, b := range pv.Bundles {
		out.Bundles = append(out.Bundles, pairingBundle{Name: b.Name, Version: b.Version, Offered: b.Offered})
	}
	for _, c := range pv.Conflicts {
		out.Conflicts = append(out.Conflicts, c.Name+" ("+c.Short+", "+c.State+")")
	}
	if !pv.RevokedBefore.IsZero() {
		out.RevokedBefore = fmtTime(pv.RevokedBefore)
	}
	return out
}

func pairView(pv provider.PairView) pairingPair {
	out := pairingPair{PairID: pv.PairID, Short: pv.Short, Name: pv.Name, Software: pv.Software, Version: pv.Version,
		Fingerprint: pv.Fingerprint, State: vocab(pv.State), Generation: "consumer " + u64(pv.EpochC) + " · this tool " + u64(pv.EpochP),
		Grants: pv.Grants, OnlyFrom: pv.OnlyFrom, Allowed: fmtTime(pv.Allowed), LastSeen: fmtTime(pv.LastSeen), ReplacedBy: pv.ReplacedBy}
	out.Revoked = pv.State == "revoked"
	out.Held = pv.State == "held"
	out.CanResume = pv.State == "held" || pv.State == "dormant"
	out.CanRevoke = pv.State != "revoked" && pv.State != "replaced"
	return out
}

func compactFingerprint(grouped string) string { return strings.ReplaceAll(grouped, " ", "") }

// pairingNeeds lists the newest Needs you notices the wiring recorded,
// from the last 30 days. Only the provider's own fixed sentences are
// shown; anything else in the audit row is left out.
func (s *Server) pairingNeeds(ctx context.Context) ([]pairingNotice, bool) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	list, err := s.st.ListAudit(ctx, store.AuditFilter{Action: AuditPairingNeedsYou, Limit: pairingNeedsMax})
	if err != nil {
		return nil, true
	}
	now := s.now()
	var out []pairingNotice
	for _, e := range list {
		if now.Sub(e.At) > pairingNeedsAge || !slices.Contains(needsTexts, e.Detail) {
			continue
		}
		out = append(out, pairingNotice{At: fmtTime(e.At), Target: e.Target, Text: needsPageText(e.Detail, s.pairing.Lockdown)})
	}
	return out, false
}

// needsRestoredPage is provider.NeedsRestored as this page shows it: the
// page has a Resume button for each held pairing, which the provider's
// sentence (also used by the command line) cannot name. Under UI lockdown
// the page hides Resume, so needsRestoredLockdown names the ways that are
// left instead.
const (
	needsRestoredPage     = "This tool's database was restored from a backup, so every pairing is held. Revoke any pairing that was revoked or disconnected after the backup; confirm each of the others with Resume on this page (or aegis pair resume <pair-id> while the server is stopped), or pair it again."
	needsRestoredLockdown = "This tool's database was restored from a backup, so every pairing is held. Revoke any pairing that was revoked or disconnected after the backup; confirm each of the others with aegis pair resume <pair-id> while the server is stopped, or turn UI lockdown off and use Resume on this page, or pair it again."
)

// needsPageText is the page's wording of a provider Needs you sentence;
// lockdown is whether UI lockdown hides the page's Resume button.
func needsPageText(t string, lockdown bool) string {
	if t == provider.NeedsRestored {
		if lockdown {
			return needsRestoredLockdown
		}
		return needsRestoredPage
	}
	return t
}

// needsTexts are the provider's Needs you sentences.
var needsTexts = []string{
	provider.NeedsStartCap, provider.NeedsWords, provider.NeedsTwice, provider.NeedsFailure, provider.NeedsFirstUse,
	provider.NeedsForeign, provider.NeedsPeerBack, provider.NeedsSelfBack, provider.NeedsDormant, provider.NeedsAddress,
	provider.NeedsRePair, provider.NeedsRotationLost, provider.NeedsConflict, provider.NeedsUnsettled,
	provider.NeedsResyncReapplied, provider.NeedsResyncStuck, provider.NeedsResyncLost, provider.NeedsResyncKey,
	provider.NeedsRestored,
}

func (s *Server) pairingPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	notice := ""
	if v := r.URL.Query()["done"]; len(v) == 1 {
		notice = pairingNotices[v[0]]
	}
	s.pairingView(w, r, c, http.StatusOK, "", notice, nil)
}

// pairingPre runs the checks every pairing POST shares: pairing on, the
// lockdown rule for actions that grant access, and the password when
// asked. It reports whether the handler may go on.
func (s *Server) pairingPre(w http.ResponseWriter, r *http.Request, c *Ctx, grants, password bool) bool {
	fail := func(status int, m string) { s.pairingView(w, r, c, status, m, "", nil) }
	if s.pairing.Service == nil {
		fail(http.StatusConflict, msgPairingOff)
		return false
	}
	if grants && s.pairing.Lockdown {
		fail(http.StatusConflict, msgPairingLockdown)
		return false
	}
	if password && !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return false
	}
	return true
}

func (s *Server) pairingDone(w http.ResponseWriter, r *http.Request, done string) {
	http.Redirect(w, r, "/settings/pairing?done="+done, http.StatusSeeOther)
}

func (s *Server) pairingFail(w http.ResponseWriter, r *http.Request, c *Ctx, err error) {
	status, m := pairingErrText(err)
	if status == http.StatusServiceUnavailable {
		s.log.Error("a pairing change failed")
	}
	s.pairingView(w, r, c, status, m, "", nil)
}

// boundedField is a single form field of at most max bytes, trimmed.
func boundedField(c *Ctx, key string, max int) (string, bool) {
	v, ok := single(c.Form, key)
	if !ok {
		if _, sent := c.Form[key]; sent {
			return "", false // sent twice
		}
		return "", true
	}
	v = strings.TrimSpace(v)
	if len(v) > max {
		return "", false
	}
	for _, r := range v {
		if isHidden(r) {
			return "", false
		}
	}
	return v, true
}

func (s *Server) pairingOpenPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	if !s.pairingPre(w, r, c, true, true) {
		return
	}
	address, ok1 := boundedField(c, "address", maxPairAddress)
	onlyFrom, ok2 := boundedField(c, "only_from", maxPairAddress)
	if !ok1 || !ok2 {
		s.pairingView(w, r, c, http.StatusBadRequest, "The address or the only-accept-from field is not valid.", "", nil)
		return
	}
	release, held := s.holdActor(w, r, c, func(status int, m string) { s.pairingView(w, r, c, status, m, "", nil) })
	if !held {
		return
	}
	defer release()
	o, err := s.pairing.Service.OpenWindow(r, address, onlyFrom)
	release()
	if err != nil {
		s.audit(r, c.Session.User, c.Addr, "pairing.window_open", "window", "refused")
		s.pairingFail(w, r, c, err)
		return
	}
	detail := "any_source"
	if onlyFrom != "" {
		detail = "only_from"
	}
	s.audit(r, c.Session.User, c.Addr, "pairing.window_open", o.Authority, detail)
	reveal := &pairingReveal{Code: o.Code.Value(), Authority: o.Authority, Expires: fmtTime(o.Expires)}
	s.pairingView(w, r, c, http.StatusOK, "", "", reveal)
}

func (s *Server) pairingClosePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	if !s.pairingPre(w, r, c, false, false) {
		return
	}
	s.pairing.Service.CloseWindow()
	s.audit(r, c.Session.User, c.Addr, "pairing.window_close", "window", "")
	s.pairingDone(w, r, "closed")
}

func (s *Server) pairingApprovePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	if !s.pairingPre(w, r, c, true, true) {
		return
	}
	id, ok1 := boundedField(c, "id", maxPairID)
	words, ok2 := single(c.Form, "words")
	choice, ok3 := boundedField(c, "choice", 16)
	onlyFrom, ok4 := boundedField(c, "only_from", maxPairAddress)
	bundles := c.Form["bundle"]
	if !ok1 || !ok2 || !ok3 || !ok4 || id == "" || len(words) > maxPairWords || len(bundles) > maxPairBundles {
		s.pairingView(w, r, c, http.StatusBadRequest, msgPairingFields, "", nil)
		return
	}
	if strings.TrimSpace(words) == "" {
		s.pairingView(w, r, c, http.StatusBadRequest, "Type the three words the other tool shows.", "", nil)
		return
	}
	if len(bundles) == 0 {
		s.pairingView(w, r, c, http.StatusBadRequest, "Tick at least one thing to share, or Deny the request.", "", nil)
		return
	}
	a := suite.Approval{ID: id, Words: hidden.New(words), Bundles: slices.Clone(bundles)}
	switch choice {
	case "":
	case "replace":
		a.Choice = provider.ChoiceReplace
	case "second":
		a.Choice = provider.ChoiceSecond
	default:
		s.pairingView(w, r, c, http.StatusBadRequest, msgPairingFields, "", nil)
		return
	}
	if onlyFrom != "" {
		a.OnlyFrom = []string{onlyFrom}
	}
	release, held := s.holdActor(w, r, c, func(status int, m string) { s.pairingView(w, r, c, status, m, "", nil) })
	if !held {
		return
	}
	defer release()
	pv, err := s.pairing.Service.Approve(r, a)
	release()
	if err != nil {
		detail := "refused"
		switch {
		case errors.Is(err, provider.ErrWrongWords):
			detail = "wrong_words"
		case errors.Is(err, provider.ErrWordsCancelled):
			detail = "cancelled"
		}
		s.audit(r, c.Session.User, c.Addr, "pairing.allow", auditID(id), detail)
		s.pairingFail(w, r, c, err)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "pairing.allow", pv.Short, strings.Join(pv.Grants, ","))
	s.pairingDone(w, r, "allowed")
}

// auditID keeps a typed id fit for the audit log: base32 characters only.
func auditID(id string) string {
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return "(not an id)"
		}
	}
	return id
}

func (s *Server) pairingDenyPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	if !s.pairingPre(w, r, c, false, false) {
		return
	}
	id, ok := boundedField(c, "id", maxPairID)
	if !ok || id == "" {
		s.pairingView(w, r, c, http.StatusBadRequest, msgPairingFields, "", nil)
		return
	}
	if err := s.pairing.Service.Deny(id); err != nil {
		s.pairingFail(w, r, c, err)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "pairing.deny", auditID(id), "")
	s.pairingDone(w, r, "denied")
}

func (s *Server) pairingRevokePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	if !s.pairingPre(w, r, c, false, true) {
		return
	}
	id, ok := boundedField(c, "id", maxPairID)
	if !ok || id == "" {
		s.pairingView(w, r, c, http.StatusBadRequest, msgPairingFields, "", nil)
		return
	}
	release, held := s.holdActor(w, r, c, func(status int, m string) { s.pairingView(w, r, c, status, m, "", nil) })
	if !held {
		return
	}
	defer release()
	err := s.pairing.Service.Revoke(id)
	release()
	if err != nil {
		s.pairingFail(w, r, c, err)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "pairing.revoke", auditID(id), "ui")
	s.pairingDone(w, r, "revoked")
}

// pairingResumePost confirms a held (restored from a backup) or dormant
// pairing, so the other tool has access again (RC-SUITE-5). It restores
// access, so it needs the password and is refused under UI lockdown, like
// Allow.
func (s *Server) pairingResumePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	if !s.pairingPre(w, r, c, true, true) {
		return
	}
	id, ok := boundedField(c, "id", maxPairID)
	if !ok || id == "" {
		s.pairingView(w, r, c, http.StatusBadRequest, msgPairingFields, "", nil)
		return
	}
	release, held := s.holdActor(w, r, c, func(status int, m string) { s.pairingView(w, r, c, status, m, "", nil) })
	if !held {
		return
	}
	defer release()
	err := s.pairing.Service.Resume(id)
	release()
	if err != nil {
		s.audit(r, c.Session.User, c.Addr, "pairing.resume", auditID(id), "refused")
		s.pairingFail(w, r, c, err)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "pairing.resume", auditID(id), "ui")
	s.pairingDone(w, r, "resumed")
}

func (s *Server) pairingDisconnectPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	if !s.pairingPre(w, r, c, false, true) {
		return
	}
	if v, _ := single(c.Form, "confirm"); v != "1" {
		s.pairingView(w, r, c, http.StatusBadRequest, "Tick the box to confirm that every pairing ends.", "", nil)
		return
	}
	release, held := s.holdActor(w, r, c, func(status int, m string) { s.pairingView(w, r, c, status, m, "", nil) })
	if !held {
		return
	}
	defer release()
	err := s.pairing.Service.DisconnectAll()
	release()
	if err != nil {
		s.pairingFail(w, r, c, err)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "pairing.disconnect_all", "all", "ui")
	s.pairingDone(w, r, "disconnect")
}

func (s *Server) pairingRotatePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	if !s.pairingPre(w, r, c, true, true) {
		return
	}
	release, held := s.holdActor(w, r, c, func(status int, m string) { s.pairingView(w, r, c, status, m, "", nil) })
	if !held {
		return
	}
	defer release()
	err := s.pairing.Service.RotateIdentity()
	release()
	if err != nil {
		s.pairingFail(w, r, c, err)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "pairing.rotate_identity", "identity", "ui")
	s.pairingDone(w, r, "rotated")
}

func u64(n uint64) string { return strconv.FormatUint(n, 10) }
