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

// EvidencePolicyStore is implemented by stores with a per-incident evidence
// budget and finding coalescing (store.SQLite). Without it the settings
// card says not available and the form is refused.
type EvidencePolicyStore interface {
	EvidencePolicy(ctx context.Context) (store.EvidencePolicy, error)
	SetEvidencePolicyAudited(ctx context.Context, p store.EvidencePolicy, e store.AuditEntry) error
}

// EvidenceShareStore is implemented by stores with the global evidence
// share (store.SQLite): the share of the size cap incident evidence may
// take before size retention trims the middle evidence of the largest
// incidents. Without it the form has no share field.
type EvidenceShareStore interface {
	EvidenceSharePct(ctx context.Context) (int, error)
	SetEvidenceSharePctAudited(ctx context.Context, pct int, e store.AuditEntry) error
}

// EvidenceShareAuditDetail is the evidence_policy.change detail of a
// global evidence share change: share_pct=<n>,via=<web|cli|env>.
func EvidenceShareAuditDetail(pct int, via string) string {
	return "share_pct=" + strconv.Itoa(pct) + ",via=" + vocab(via)
}

// AuditEvidencePolicyChange is the audit action of an evidence policy
// change; the detail is EvidencePolicyAuditDetail.
const AuditEvidencePolicyChange = "evidence_policy.change"

// EvidencePolicyAuditDetail is the audit detail of an evidence policy
// change: keep_first=<n>,keep_last=<n>,cooldown_s=<n>,max_rows=<n>,via=<web|cli>.
func EvidencePolicyAuditDetail(p store.EvidencePolicy, via string) string {
	return "keep_first=" + strconv.Itoa(p.KeepFirst) + ",keep_last=" + strconv.Itoa(p.KeepLast) +
		",cooldown_s=" + strconv.FormatInt(int64(p.FindingCooldown/time.Second), 10) +
		",max_rows=" + strconv.Itoa(p.MaxFindingRows) + ",via=" + vocab(via)
}

// evidencePolicyCard is the settings page's evidence policy form.
type evidencePolicyCard struct {
	Available                  bool
	Known                      bool
	KeepFirst, KeepLast        int
	CooldownS                  int64
	MaxRows                    int
	KeepMin, KeepMax           int
	CooldownMin, CooldownMax   int64
	RowsMin, RowsMax           int
	DefFirst, DefLast, DefRows int
	DefCooldownS               int64
	// The global evidence share (ShareAvailable when the store has it).
	ShareAvailable     bool
	SharePct           int
	ShareMin, ShareMax int
	DefShare           int
}

func (s *Server) evidencePolicyCard(ctx context.Context) evidencePolicyCard {
	d := store.DefaultEvidencePolicy
	c := evidencePolicyCard{KeepMin: store.MinEvidenceKeep, KeepMax: store.MaxEvidenceKeep,
		CooldownMin: int64(store.MinFindingCooldown / time.Second), CooldownMax: int64(store.MaxFindingCooldown / time.Second),
		RowsMin: store.MinFindingRows, RowsMax: store.MaxFindingRows,
		DefFirst: d.KeepFirst, DefLast: d.KeepLast, DefRows: d.MaxFindingRows, DefCooldownS: int64(d.FindingCooldown / time.Second)}
	es, ok := s.st.(EvidencePolicyStore)
	if !ok {
		return c
	}
	c.Available = true
	p, err := es.EvidencePolicy(ctx)
	if err != nil {
		return c
	}
	c.Known, c.KeepFirst, c.KeepLast, c.MaxRows = true, p.KeepFirst, p.KeepLast, p.MaxFindingRows
	c.CooldownS = int64(p.FindingCooldown / time.Second)
	c.ShareMin, c.ShareMax, c.DefShare = store.MinEvidenceSharePct, store.MaxEvidenceSharePct, store.DefaultEvidenceSharePct
	if ss, ok := s.st.(EvidenceShareStore); ok {
		pct, err := ss.EvidenceSharePct(ctx)
		if err != nil {
			c.Known = false // the form must not offer a value it could not read
			return c
		}
		c.ShareAvailable, c.SharePct = true, pct
	}
	return c
}

// parseBounded reads a decimal integer of at most six digits (no sign, no
// leading zero) within lo..hi.
func parseBounded(v string, lo, hi int) (int, bool) {
	v = strings.TrimSpace(v)
	if len(v) < 1 || len(v) > 6 || strings.Trim(v, "0123456789") != "" || (len(v) > 1 && v[0] == '0') {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, false
	}
	return n, true
}

// settingsEvidencePost changes the evidence policy: admins only, CSRF
// (guard), current password, each part audited in the transaction that
// saves it (fail closed: when its audit row cannot be written the part is
// not changed). The store validates the bounds again; they are safety
// guarantees, not settings.
func (s *Server) settingsEvidencePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	fail := func(status int, m string) { s.settingsView(w, r, c, status, m, "") }
	es, ok := s.st.(EvidencePolicyStore)
	if !ok {
		fail(http.StatusNotImplemented, "The evidence policy is not available with this database.")
		return
	}
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	fv, _ := single(c.Form, "keep_first")
	lv, _ := single(c.Form, "keep_last")
	cv, _ := single(c.Form, "cooldown_s")
	rv, _ := single(c.Form, "max_rows")
	first, ok1 := parseBounded(fv, store.MinEvidenceKeep, store.MaxEvidenceKeep)
	last, ok2 := parseBounded(lv, store.MinEvidenceKeep, store.MaxEvidenceKeep)
	cool, ok3 := parseBounded(cv, int(store.MinFindingCooldown/time.Second), int(store.MaxFindingCooldown/time.Second))
	rows, ok4 := parseBounded(rv, store.MinFindingRows, store.MaxFindingRows)
	ss, hasShare := s.st.(EvidenceShareStore)
	share, ok5 := 0, true
	if hasShare && len(c.Form["share_pct"]) > 0 {
		sv, _ := single(c.Form, "share_pct") // given twice reads as "" and is refused
		share, ok5 = parseBounded(sv, store.MinEvidenceSharePct, store.MaxEvidenceSharePct)
	} else {
		hasShare = false // absent (an older form or a script) keeps the stored share
	}
	if !ok5 {
		fail(http.StatusBadRequest, "Set the evidence share from "+strconv.Itoa(store.MinEvidenceSharePct)+" to "+
			strconv.Itoa(store.MaxEvidenceSharePct)+" percent of the maximum database size.")
		return
	}
	if !ok1 || !ok2 || !ok3 || !ok4 {
		fail(http.StatusBadRequest, "Keep "+strconv.Itoa(store.MinEvidenceKeep)+" to "+strconv.Itoa(store.MaxEvidenceKeep)+
			" first and last evidence events, a cooldown of "+strconv.Itoa(int(store.MinFindingCooldown/time.Second))+" to "+
			strconv.Itoa(int(store.MaxFindingCooldown/time.Second))+" seconds and "+strconv.Itoa(store.MinFindingRows)+" to "+
			strconv.Itoa(store.MaxFindingRows)+" finding rows per incident.")
		return
	}
	p := store.EvidencePolicy{KeepFirst: first, KeepLast: last, FindingCooldown: time.Duration(cool) * time.Second, MaxFindingRows: rows}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	// Each part that equals what is stored is left alone: nothing written,
	// nothing audited (as "aegis evidence-policy set" does). A part that
	// cannot be read is attempted: the store validates and audits it.
	policyChanged, shareChanged := true, hasShare
	if curP, err := es.EvidencePolicy(ctx); err == nil {
		policyChanged = curP != p
	}
	if hasShare {
		if cur, err := ss.EvidenceSharePct(ctx); err == nil {
			shareChanged = cur != share
		}
	}
	if !policyChanged && !shareChanged {
		settingsUnchanged(w, r)
		return
	}
	release, held := s.holdActor(w, r, c, fail)
	if !held {
		return
	}
	defer release()
	detail := EvidencePolicyAuditDetail(p, "web")
	if policyChanged {
		if err := es.SetEvidencePolicyAudited(ctx, p, s.settingAudit(c, AuditEvidencePolicyChange, detail)); err != nil {
			if s.settingFailed(r, c, AuditEvidencePolicyChange, detail, err) {
				fail(http.StatusServiceUnavailable, msgMaybeSaved)
				return
			}
			if errors.Is(err, store.ErrInvalid) {
				fail(http.StatusBadRequest, "The database refused that evidence policy.")
				return
			}
			fail(http.StatusServiceUnavailable, msgStore)
			return
		}
	}
	if shareChanged {
		saved := "The evidence policy was saved, but "
		if !policyChanged {
			saved = "The evidence policy was already in force, but "
		}
		sd := EvidenceShareAuditDetail(share, "web")
		if err := ss.SetEvidenceSharePctAudited(ctx, share, s.settingAudit(c, AuditEvidencePolicyChange, sd)); err != nil {
			switch {
			case s.settingFailed(r, c, AuditEvidencePolicyChange, sd, err):
				fail(http.StatusServiceUnavailable, saved+"the evidence share may or may not have been saved. Reload this page to see what is stored.")
			case errors.Is(err, store.ErrInvalid):
				fail(http.StatusBadRequest, saved+"the database refused that evidence share.")
			default:
				fail(http.StatusServiceUnavailable, saved+"the evidence share was not. "+msgStore)
			}
			return
		}
	}
	http.Redirect(w, r, "/settings?done=evidence", http.StatusSeeOther)
}
