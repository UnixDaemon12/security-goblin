package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// SizePolicyStore is implemented by stores with size-based retention
// (store.SQLite). A store without it shows the size policy as not
// available, and the settings form is refused. SetSizePolicyAudited saves
// the policy and the audit row it is given in one transaction: if either
// fails, nothing changes.
type SizePolicyStore interface {
	SizePolicy(ctx context.Context) (store.SizePolicy, error)
	SetSizePolicyAudited(ctx context.Context, p store.SizePolicy, e store.AuditEntry) error
}

// FloorShareStore is implemented by stores whose size-based retention
// shortens the recent floor when its events would take more than a share
// of the cap (store.SQLite). Without it the control is not offered. The
// setter saves the share and its audit row in one transaction.
type FloorShareStore interface {
	FloorSharePct(ctx context.Context) (int, error)
	SetFloorSharePctAudited(ctx context.Context, pct int, e store.AuditEntry) error
}

// settingAudit is the audit row of a settings form change, saved by the
// store in the same transaction as the setting (the Set*Audited methods),
// so a retention-relevant setting never changes without it.
func (s *Server) settingAudit(c *Ctx, action, detail string) store.AuditEntry {
	a := ""
	if c.Addr.IsValid() {
		a = c.Addr.String()
	}
	return store.AuditEntry{At: s.now(), Actor: c.Session.User, Addr: a, Action: action, Target: "storage", Detail: detail}
}

// msgMaybeSaved answers a settings change whose commit outcome is unknown
// (store.ErrUncertain).
const msgMaybeSaved = "The change may or may not have been saved. Reload this page to see what is stored before trying again."

// settingFailed records a settings change the store refused or could not
// save (nothing changed): the same row with ",result=fail", best effort.
// When the outcome is unknown (store.ErrUncertain: the setting and its row
// were saved together or not at all) the row ends in ",result=uncertain"
// and settingFailed reports true: the caller answers msgMaybeSaved.
func (s *Server) settingFailed(r *http.Request, c *Ctx, action, detail string, err error) (uncertain bool) {
	if errors.Is(err, store.ErrUncertain) {
		s.audit(r, c.Session.User, c.Addr, action, "storage", detail+",result=uncertain")
		return true
	}
	s.audit(r, c.Session.User, c.Addr, action, "storage", detail+",result=fail")
	return false
}

// sizePolicyCard is the settings page's size policy form.
type sizePolicyCard struct {
	Available bool
	Known     bool // the store answered
	Prune     bool
	High      int
	Low       int
	Min, Max  int
	DefHigh   int
	DefLow    int

	// The recent-floor share control (FloorShareStore).
	FloorAvailable     bool
	FloorKnown         bool
	FloorPct           int
	FloorMin, FloorMax int
	FloorDef           int
	FloorMinutes       int // the recent floor when it fits (store.SpaceRecentFloor)
}

func (s *Server) sizePolicyStore() (SizePolicyStore, bool) {
	ps, ok := s.st.(SizePolicyStore)
	return ps, ok
}

func (s *Server) sizePolicyCard(ctx context.Context) sizePolicyCard {
	c := sizePolicyCard{Min: store.MinSizePct, Max: store.MaxSizePct,
		DefHigh: store.DefaultSizePolicy.HighPct, DefLow: store.DefaultSizePolicy.LowPct,
		FloorMin: store.MinFloorSharePct, FloorMax: store.MaxFloorSharePct, FloorDef: store.DefaultFloorSharePct,
		FloorMinutes: int(store.SpaceRecentFloor / time.Minute)}
	if fs, ok := s.st.(FloorShareStore); ok {
		c.FloorAvailable = true
		if pct, err := fs.FloorSharePct(ctx); err == nil {
			c.FloorKnown, c.FloorPct = true, pct
		}
	}
	ps, ok := s.sizePolicyStore()
	if !ok {
		return c
	}
	c.Available = true
	p, err := ps.SizePolicy(ctx)
	if err != nil {
		return c
	}
	c.Known, c.Prune, c.High, c.Low = true, p.Mode == store.SizePrune, p.HighPct, p.LowPct
	return c
}

// AuditSizePolicyChange is the audit action of a size policy change, from
// the settings page and from "aegis size-policy" alike; the detail's via
// field tells them apart (SizePolicyAuditDetail).
const AuditSizePolicyChange = "size_policy.change"

// SizePolicyAuditDetail is the audit detail of a size policy change:
// mode=<prune|refuse>,high=<n>,low=<n>,via=<web|cli>.
func SizePolicyAuditDetail(p store.SizePolicy, via string) string {
	return "mode=" + vocab(string(p.Mode)) + ",high=" + strconv.Itoa(p.HighPct) + ",low=" + strconv.Itoa(p.LowPct) + ",via=" + vocab(via)
}

// parsePct reads a whole percentage of at most two digits.
func parsePct(v string) (int, bool) {
	v = strings.TrimSpace(v)
	if len(v) < 1 || len(v) > 2 || strings.Trim(v, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	return n, err == nil
}

// FloorShareAuditDetail is the audit detail of a recent-floor share
// change (action size_policy.change): mode=floor_share,pct=<n>,via=<web|cli>.
func FloorShareAuditDetail(pct int, via string) string {
	return "mode=floor_share,pct=" + strconv.Itoa(pct) + ",via=" + vocab(via)
}

// settingsSizePost changes the size policy: admins only, CSRF (guard),
// current password, audited in the same transaction (fail closed: when the
// audit row cannot be written the policy is not changed). The store
// validates the bounds again. The
// form with mode=floor_share changes only the recent-floor share.
func (s *Server) settingsSizePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	fail := func(status int, m string) { s.settingsView(w, r, c, status, m, "") }
	mode, _ := single(c.Form, "mode")
	if mode == "floor_share" {
		s.floorSharePost(w, r, c, fail)
		return
	}
	ps, ok := s.sizePolicyStore()
	if !ok {
		fail(http.StatusNotImplemented, "The size policy is not available with this database.")
		return
	}
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	hv, _ := single(c.Form, "high_pct")
	lv, _ := single(c.Form, "low_pct")
	p := store.SizePolicy{Mode: store.SizeMode(mode)}
	if p.Mode != store.SizePrune && p.Mode != store.SizeRefuse {
		fail(http.StatusBadRequest, "Choose prune or refuse.")
		return
	}
	hi, ok1 := parsePct(hv)
	lo, ok2 := parsePct(lv)
	if !ok1 || !ok2 || hi < store.MinSizePct || hi > store.MaxSizePct || lo < store.MinSizePct || lo >= hi {
		fail(http.StatusBadRequest, "Set the high mark from "+strconv.Itoa(store.MinSizePct)+" to "+strconv.Itoa(store.MaxSizePct)+
			" percent and the low mark from "+strconv.Itoa(store.MinSizePct)+" percent to below the high mark.")
		return
	}
	p.HighPct, p.LowPct = hi, lo
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	// A policy already in force is not saved again (nothing written or
	// audited). When it cannot be read, the change is attempted: the
	// store validates and audits it as usual.
	if cur, err := ps.SizePolicy(ctx); err == nil && cur == p {
		settingsUnchanged(w, r)
		return
	}
	release, held := s.holdActor(w, r, c, fail)
	if !held {
		return
	}
	defer release()
	detail := SizePolicyAuditDetail(p, "web")
	err := ps.SetSizePolicyAudited(ctx, p, s.settingAudit(c, AuditSizePolicyChange, detail))
	release()
	if err != nil {
		if s.settingFailed(r, c, AuditSizePolicyChange, detail, err) {
			fail(http.StatusServiceUnavailable, msgMaybeSaved)
			return
		}
		if errors.Is(err, store.ErrInvalid) {
			fail(http.StatusBadRequest, "The database refused that size policy.")
			return
		}
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	http.Redirect(w, r, "/settings?done=size", http.StatusSeeOther)
}

// floorSharePost sets the recent-floor share (same guard, re-auth and audit
// action as the size policy).
func (s *Server) floorSharePost(w http.ResponseWriter, r *http.Request, c *Ctx, fail func(int, string)) {
	fs, ok := s.st.(FloorShareStore)
	if !ok {
		fail(http.StatusNotImplemented, "The recent-event share is not available with this database.")
		return
	}
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	v, _ := single(c.Form, "floor_share_pct")
	pct, ok := parsePct(v)
	if !ok || pct < store.MinFloorSharePct || pct > store.MaxFloorSharePct {
		fail(http.StatusBadRequest, "Set the recent-event share from "+strconv.Itoa(store.MinFloorSharePct)+" to "+
			strconv.Itoa(store.MaxFloorSharePct)+" percent of the cap.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if cur, err := fs.FloorSharePct(ctx); err == nil && cur == pct {
		settingsUnchanged(w, r)
		return
	}
	release, held := s.holdActor(w, r, c, fail)
	if !held {
		return
	}
	defer release()
	detail := FloorShareAuditDetail(pct, "web")
	err := fs.SetFloorSharePctAudited(ctx, pct, s.settingAudit(c, AuditSizePolicyChange, detail))
	release()
	if err != nil {
		if s.settingFailed(r, c, AuditSizePolicyChange, detail, err) {
			fail(http.StatusServiceUnavailable, msgMaybeSaved)
			return
		}
		if errors.Is(err, store.ErrInvalid) {
			fail(http.StatusBadRequest, "The database refused that share.")
			return
		}
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	http.Redirect(w, r, "/settings?done=floor", http.StatusSeeOther)
}
