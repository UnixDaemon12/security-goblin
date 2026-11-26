package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Incident export: a redacted JSON capsule an admin can hand to someone
// else. Written fresh for v2 (the legacy internal/capsule renders synthetic
// fixtures only).
//
// What is protected:
//   - subjects, addresses, hosts and source ids are replaced by per-export
//     pseudonyms: HMAC-SHA256 under a 32-byte random key made for this
//     export and never stored, so two exports cannot be linked by
//     pseudonym and nobody (Security Goblin included) can reverse one;
//   - raw lines, notes, status reasons, staff user names, parser attributes
//     and source event ids are left out, and the capsule lists what it left
//     out.
//
// What is NOT protected: pseudonyms keep equality within one export (the
// same address gets the same pseudonym), and counts, ordering, timing,
// ports, rule ids and address scope (private, public, ...) stay visible.
// This is redaction, not anonymization.

// ExportEvidenceCap is the most evidence events one capsule holds. The
// store returns evidence a page (store.MaxEvidencePage) at a time; the
// export pages through it newest first up to this cap and sets
// evidence_truncated when older evidence exists beyond it.
const ExportEvidenceCap = 10 * store.MaxEvidencePage

// incidentEvidenceUpTo pages through an incident's evidence, newest first,
// and returns at most max events plus whether older evidence exists.
func incidentEvidenceUpTo(ctx context.Context, st store.Store, id int64, max int) ([]store.StoredEvent, bool, error) {
	var out []store.StoredEvent
	var before int64
	for {
		// One more than still fits, so a full page past the cap shows
		// that older evidence exists.
		want := min(store.MaxEvidencePage, max-len(out)+1)
		page, err := st.IncidentEvidence(ctx, id, before, want)
		if err != nil {
			return nil, false, err
		}
		if len(out)+len(page) > max {
			return append(out, page[:max-len(out)]...), true, nil
		}
		out = append(out, page...)
		if len(page) < want {
			return out, false, nil
		}
		before = page[len(page)-1].RowID
	}
}

// ExportFormat names the capsule format.
const ExportFormat = "security-goblin.incident-export"

type pseudonymizer struct {
	key []byte
}

func newPseudonymizer() (*pseudonymizer, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return &pseudonymizer{key: k}, nil
}

// of returns kind + "-" + 16 hex digits of HMAC(key, kind 0x00 value), or
// "" for an empty value.
func (p *pseudonymizer) of(kind, value string) string {
	if value == "" {
		return ""
	}
	m := hmac.New(sha256.New, p.key)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return kind + "-" + hex.EncodeToString(m.Sum(nil)[:8])
}

// addr pseudonymizes an address in canonical form, so "::ffff:192.0.2.1"
// and "192.0.2.1" get the same pseudonym. Unparseable text is still
// pseudonymized (as text), never passed through.
func (p *pseudonymizer) addr(s string) string {
	if s == "" {
		return ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return p.of("addr", a.Unmap().WithZone("").String())
	}
	return p.of("addr", s)
}

func (p *pseudonymizer) addrOf(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return p.of("addr", a.Unmap().WithZone("").String())
}

// addrScope says what kind of address it was without saying which.
func addrScope(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	switch {
	case a.IsLoopback():
		return "loopback"
	case a.IsPrivate():
		return "private"
	case a.IsLinkLocalUnicast():
		return "link-local"
	case a.IsMulticast():
		return "multicast"
	case a.IsUnspecified():
		return "unspecified"
	}
	return "public"
}

func scopeOf(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return addrScope(a.String())
}

type exportIncident struct {
	ID          int64      `json:"id"`
	RuleID      string     `json:"rule_id"`
	Title       string     `json:"title"`
	Severity    string     `json:"severity"`
	Confidence  string     `json:"confidence"`
	Status      string     `json:"status"`
	Opened      time.Time  `json:"opened"`
	LastSeen    time.Time  `json:"last_seen"`
	Findings    int        `json:"findings"`
	Events      int        `json:"events"`
	Source      string     `json:"source,omitempty"`
	Subject     string     `json:"subject,omitempty"`
	RemoteAddr  string     `json:"remote_addr,omitempty"`
	RemoteScope string     `json:"remote_scope,omitempty"`
	Snoozed     *time.Time `json:"snoozed_until,omitempty"`
	// PrunedEvidence counts evidence deleted by size retention before its
	// finding was stored; ReleasedEvidence counts evidence events released
	// from protection by the evidence budgets. Findings includes coalesced repeats; Events counts
	// every evidence event ever linked.
	PrunedEvidence   int `json:"pruned_evidence"`
	ReleasedEvidence int `json:"released_evidence"`
	// Flood, FoldedGroups, FoldedFindings and AddrOverflow are the API's
	// incident flood fields (see docs/api.md).
	Flood          bool `json:"flood"`
	FoldedGroups   int  `json:"folded_groups"`
	FoldedFindings int  `json:"folded_findings"`
	AddrOverflow   int  `json:"addr_overflow"`
	// NewSinceAck counts findings that joined the incident after it was
	// acknowledged (any status change resets it).
	NewSinceAck int `json:"new_since_ack"`
}

type exportFinding struct {
	RuleID      string    `json:"rule_id"`
	Revision    uint16    `json:"revision"`
	Severity    string    `json:"severity"`
	Confidence  string    `json:"confidence"`
	Title       string    `json:"title"`
	At          time.Time `json:"at"`
	Recorded    time.Time `json:"recorded"`
	Count       int       `json:"count"`
	Source      string    `json:"source,omitempty"`
	Subject     string    `json:"subject,omitempty"`
	RemoteAddr  string    `json:"remote_addr,omitempty"`
	RemoteScope string    `json:"remote_scope,omitempty"`
	Evidence    []string  `json:"evidence"` // refs into "evidence", or "missing" when not in this export
	// PrunedEvidence counts this finding's evidence events size-based
	// retention had deleted before it was stored; ReleasedEvidence its
	// evidence events released from protection.
	PrunedEvidence   int `json:"pruned_evidence"`
	ReleasedEvidence int `json:"released_evidence"`
}

type exportEvent struct {
	Ref           string     `json:"ref"`
	Source        string     `json:"source"`
	Kind          string     `json:"kind"`
	Outcome       string     `json:"outcome,omitempty"`
	Action        string     `json:"action,omitempty"`
	Observed      *time.Time `json:"observed"` // source clock; null when the source gave none
	Received      time.Time  `json:"received"` // Security Goblin's clock
	Host          string     `json:"host,omitempty"`
	App           string     `json:"app,omitempty"`
	Subject       string     `json:"subject,omitempty"`
	RemoteAddr    string     `json:"remote_addr,omitempty"`
	RemoteScope   string     `json:"remote_scope,omitempty"`
	RemotePort    uint16     `json:"remote_port,omitempty"`
	LocalAddr     string     `json:"local_addr,omitempty"`
	LocalScope    string     `json:"local_scope,omitempty"`
	LocalPort     uint16     `json:"local_port,omitempty"`
	Protocol      string     `json:"protocol,omitempty"`
	Parser        string     `json:"parser"`
	ParserVersion uint16     `json:"parser_version"`
	RawWithheld   bool       `json:"raw_withheld,omitempty"`
}

type exportStatus struct {
	At   time.Time `json:"at"`
	From string    `json:"from"`
	To   string    `json:"to"`
}

type exportCoverage struct {
	Source        string     `json:"source"`
	State         string     `json:"state"`
	LastReceipt   *time.Time `json:"last_receipt"`
	ExpectedEvery int64      `json:"expected_every_seconds"`
}

type exportCoverageSummary struct {
	Fresh    int `json:"fresh"`
	Stale    int `json:"stale"`
	Silent   int `json:"silent"`
	Never    int `json:"never"`
	Unknown  int `json:"unknown"`
	Disabled int `json:"disabled"`
	Total    int `json:"total"`
}

type exportCapsule struct {
	Format          string                 `json:"format"`
	Version         int                    `json:"version"`
	ExportedAt      time.Time              `json:"exported_at"`
	Incident        exportIncident         `json:"incident"`
	Findings        []exportFinding        `json:"findings"`
	Evidence        []exportEvent          `json:"evidence"`
	EvidenceLimited bool                   `json:"evidence_truncated"`
	StatusHistory   []exportStatus         `json:"status_history"`
	Coverage        []exportCoverage       `json:"coverage"` // sources this incident refers to
	CoverageAll     *exportCoverageSummary `json:"coverage_summary"`
	Pseudonyms      string                 `json:"pseudonyms"`
	NotIncluded     []string               `json:"not_included"`
	Caveats         []string               `json:"caveats"`
}

var exportNotIncluded = []string{
	"raw log lines",
	"notes",
	"status change reasons and the staff who made them",
	"parser attributes",
	"source event ids",
	"real subjects, addresses, hosts and source ids (pseudonymized)",
	"the pseudonym key (made for this export and discarded)",
	"who exported this capsule",
}

var exportCaveats = []string{
	"Pseudonyms are equal for equal values within this export only; counts, ordering, timing, ports and address scope remain visible. This is redaction, not anonymization.",
	"Observed times come from the source's clock and may be wrong; received times are Security Goblin's.",
	"Coverage is as of the export, not as of the incident. A quiet source is not proof that nothing happened.",
	"This capsule is a copy for sharing. It is not signed and does not prove where it came from.",
	"The findings list holds recorded finding rows; the incident's findings count also includes repeats coalesced into it. pruned_evidence counts evidence not kept (deleted by size retention, or beyond the per-incident evidence budget).",
}

// buildExport assembles a capsule. It reads only; the caller audits.
func (s *Server) buildExport(ctx context.Context, id int64) (*exportCapsule, error) {
	inc, err := s.st.GetIncident(ctx, id)
	if err != nil {
		return nil, err
	}
	evs, evMore, err := incidentEvidenceUpTo(ctx, s.st, id, ExportEvidenceCap)
	if err != nil {
		return nil, err
	}
	srcs, err := s.st.ListSources(ctx)
	if err != nil {
		return nil, err
	}
	stats, err := s.st.SourceStats(ctx)
	if err != nil {
		return nil, err
	}
	ps, err := newPseudonymizer()
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	is := inc.IncidentSummary
	c := &exportCapsule{Format: ExportFormat, Version: 1, ExportedAt: now, NotIncluded: exportNotIncluded, Caveats: exportCaveats,
		Pseudonyms: "HMAC-SHA256 under a random key made for this export and discarded",
		Incident: exportIncident{ID: is.ID, RuleID: is.RuleID, Title: vis(is.Title), Severity: is.Severity.String(),
			Confidence: is.Confidence.String(), Status: string(is.Status), Opened: is.Opened.UTC(), LastSeen: is.LastSeen.UTC(),
			Findings: is.Findings, Events: is.Events, Source: ps.of("src", is.Source), Subject: ps.of("user", is.Subject),
			RemoteAddr: ps.addr(is.RemoteAddr), RemoteScope: addrScope(is.RemoteAddr), PrunedEvidence: max(is.PrunedEvidence, 0), ReleasedEvidence: max(is.ReleasedEvidence, 0),
			Flood: is.Flood, FoldedGroups: max(is.FoldedGroups, 0), FoldedFindings: max(is.FoldedFindings, 0), AddrOverflow: max(is.AddrOverflow, 0), NewSinceAck: max(is.NewSinceAck, 0)},
		Findings: []exportFinding{}, Evidence: []exportEvent{}, StatusHistory: []exportStatus{}, Coverage: []exportCoverage{}}
	if !is.SnoozedUntil.IsZero() && now.Before(is.SnoozedUntil) {
		t := is.SnoozedUntil.UTC()
		c.Incident.Snoozed = &t
	}
	refs := map[detect.EventRef]string{}
	used := map[string]bool{}
	if is.Source != "" {
		used[is.Source] = true
	}
	c.EvidenceLimited = evMore
	for i, e := range evs {
		ref := "event-" + strconv.Itoa(i+1)
		refs[detect.EventRef{Source: e.Source, SourceEventID: e.SourceEventID}] = ref
		used[e.Source] = true
		x := exportEvent{Ref: ref, Source: ps.of("src", e.Source), Kind: string(e.Kind), Outcome: outcomeText(e.Outcome),
			Action: actionText(e.Action), Received: e.Received.UTC(), Host: ps.of("host", e.Host), App: e.App,
			Subject: ps.of("user", e.Subject), RemoteAddr: ps.addrOf(e.RemoteAddr), RemoteScope: scopeOf(e.RemoteAddr),
			RemotePort: e.RemotePort, LocalAddr: ps.addrOf(e.LocalAddr), LocalScope: scopeOf(e.LocalAddr), LocalPort: e.LocalPort,
			Protocol: e.Protocol, Parser: e.Parser, ParserVersion: e.ParserVersion, RawWithheld: len(e.Raw) > 0}
		if !e.Observed.IsZero() {
			t := e.Observed.UTC()
			x.Observed = &t
		}
		c.Evidence = append(c.Evidence, x)
	}
	fl := slices.Clone(inc.FindingsList)
	slices.SortStableFunc(fl, func(a, b store.FindingRecord) int { return a.Finding.At.Compare(b.Finding.At) })
	for _, f := range fl {
		fd := f.Finding
		if fd.Source != "" {
			used[fd.Source] = true
		}
		x := exportFinding{RuleID: fd.RuleID, Revision: fd.Revision, Severity: fd.Severity.String(), Confidence: fd.Confidence.String(),
			Title: vis(fd.Title), At: fd.At.UTC(), Recorded: f.Recorded.UTC(), Count: fd.Count, Source: ps.of("src", fd.Source),
			Subject: ps.of("user", fd.Subject), RemoteAddr: ps.addr(fd.RemoteAddr), RemoteScope: addrScope(fd.RemoteAddr),
			Evidence: make([]string, 0, len(fd.Evidence)), PrunedEvidence: max(f.PrunedEvidence, 0), ReleasedEvidence: max(f.ReleasedEvidence, 0)}
		for _, r := range fd.Evidence {
			if ref, ok := refs[r]; ok {
				x.Evidence = append(x.Evidence, ref)
			} else {
				x.Evidence = append(x.Evidence, "missing")
			}
		}
		c.Findings = append(c.Findings, x)
	}
	for _, h := range inc.History {
		c.StatusHistory = append(c.StatusHistory, exportStatus{At: h.At.UTC(), From: string(h.From), To: string(h.To)})
	}
	rows, sum := buildCoverage(srcs, stats, s.now())
	c.CoverageAll = &exportCoverageSummary{Fresh: sum.Fresh, Stale: sum.Stale, Silent: sum.Silent, Never: sum.Never,
		Unknown: sum.Unknown, Disabled: sum.Disabled, Total: sum.Total}
	for _, row := range rows {
		if !used[row.ID] {
			continue
		}
		x := exportCoverage{Source: ps.of("src", row.ID), State: row.State, ExpectedEvery: int64(row.Expected / time.Second)}
		if !row.Last.IsZero() {
			t := row.Last.UTC()
			x.LastReceipt = &t
		}
		c.Coverage = append(c.Coverage, x)
	}
	return c, nil
}

func (s *Server) incidentExportPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	capsule, err := s.buildExport(ctx, c.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.messageFor(w, r, c, http.StatusNotFound, "Incident", "There is no such incident.")
		return
	case err != nil:
		s.messageFor(w, r, c, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	b, err := json.MarshalIndent(capsule, "", "  ")
	if err != nil {
		plain(w, http.StatusInternalServerError, "cannot encode the export")
		return
	}
	s.audit(r, c.Session.User, c.Addr, "incident.export", incidentTarget(c.ID), "evidence="+strconv.Itoa(len(capsule.Evidence)))
	name := "security-goblin-incident-" + strconv.FormatInt(c.ID, 10) + "-" + capsule.ExportedAt.Format("20060102T150405Z") + ".json"
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(b, '\n'))
}
