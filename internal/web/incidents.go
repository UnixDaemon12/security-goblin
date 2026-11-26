package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Incident pages: the dashboard, the incident list and one incident's
// detail with its writes (status, notes, snooze). Viewers read; admins
// write, and every write is audited with a fixed-vocabulary detail (never
// the note or reason text).

const (
	incidentPageSize  = 50
	evidencePageLimit = 200
	maxQueryLen       = 128
	maxNoteLen        = 4096
	maxReasonLen      = 1024
)

type incidentRow struct {
	ID         int64
	Title      string
	Rule       string
	Severity   string
	Confidence string
	Status     string
	Opened     string
	LastSeen   string
	Age        string
	Source     string
	Subject    string
	Remote     string
	Findings   int // every finding, coalesced repeats included
	Events     int // every evidence event ever linked
	// Pruned is all evidence not kept (Deleted + Released), for the
	// list. Deleted: events size retention deleted before their findings
	// were stored. Released: events no longer kept as evidence (evidence
	// budget or global bound), still in event search until retention
	// deletes them.
	Pruned   int
	Deleted  int
	Released int
	Snoozed  string // "" = not snoozed
	// Flood: an incident flood incident. FloodLine words it ("Incident
	// flood: N groups folded from <source>"); FoldedFindings and
	// AddrOverflow are its counts.
	Flood          bool
	FloodLine      string
	FoldedFindings int
	AddrOverflow   int
	// NewSinceAck is the findings that joined an acknowledged incident
	// after its acknowledgement (shown as "N new since acknowledged"); 0
	// for other statuses.
	NewSinceAck int
}

// floodLine words a flood incident for the list and the page.
func floodLine(i store.IncidentSummary) string {
	n := max(i.FoldedGroups, 0)
	groups := strconv.Itoa(n) + " groups"
	switch {
	case n == 1:
		groups = "1 group"
	case n >= store.MaxFloodGroups:
		groups = "at least " + groups
	}
	from := "several sources"
	if i.Source != "" {
		from = vis(i.Source)
	}
	return "Incident flood: " + groups + " folded from " + from
}

func (s *Server) incidentRow(i store.IncidentSummary, now time.Time) incidentRow {
	r := incidentRow{ID: i.ID, Title: i.Title, Rule: i.RuleID, Severity: i.Severity.String(), Confidence: i.Confidence.String(),
		Status: string(i.Status), Opened: fmtTime(i.Opened), LastSeen: fmtTime(i.LastSeen), Age: fmtAge(now, i.LastSeen),
		Source: i.Source, Subject: i.Subject, Remote: i.RemoteAddr, Findings: i.Findings, Events: i.Events,
		Deleted: max(i.PrunedEvidence, 0), Released: max(i.ReleasedEvidence, 0)}
	r.Pruned = r.Deleted + r.Released
	r.AddrOverflow = max(i.AddrOverflow, 0)
	if i.Status == store.StatusAck {
		r.NewSinceAck = max(i.NewSinceAck, 0)
	}
	if i.Flood {
		r.Flood, r.FloodLine, r.FoldedFindings = true, floodLine(i), max(i.FoldedFindings, 0)
	}
	if !i.SnoozedUntil.IsZero() && now.Before(i.SnoozedUntil) {
		r.Snoozed = fmtTime(i.SnoozedUntil)
	}
	return r
}

// ---- dashboard ----

type sevCount struct {
	Name  string
	Count int
}

type dashboardData struct {
	CountsKnown bool
	Counts      []sevCount
	OpenTotal   int
	Recent      []incidentRow
	RecentKnown bool
	CovKnown    bool
	Coverage    coverageSummary
	Attention   []coverageRow // stale, silent or never, at most 8
	Engine      engineView
	Dropped     uint64 // intake drops (queue full), lifetime total over every source; valid with CovKnown
	StoreKnown  bool
	Sizes       storageSizes
	Conns       ConnStats // the web listener's connection cap; shown when it refused any

	ProxyWarning bool // admins only: an unlisted same-host reverse proxy was seen
	// BackupPruneWhy is set when the last backup is fine but removing
	// older backups failed (fixed text, never a path).
	BackupPruneWhy string
	// SuiteFrozen: suite pairing refuses all access after a records write
	// that could not be confirmed (P2-3).
	SuiteFrozen bool
}

func (s *Server) dashboardPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	now := s.now()
	d := dashboardData{Engine: s.engineView()}
	d.ProxyWarning = c.Session.Role == string(store.RoleAdmin) && s.proxyWarn.Load()
	d.BackupPruneWhy = s.backupCard().PruneWhy
	d.SuiteFrozen = s.pairing.Service.RecordsFrozen()
	if counts, err := s.st.CountOpen(ctx); err == nil {
		d.CountsKnown = true
		for i := len(severityNames) - 1; i >= 0; i-- {
			n := counts[detect.Severity(i+1)]
			d.Counts = append(d.Counts, sevCount{Name: severityNames[i], Count: n})
			d.OpenTotal += n
		}
	}
	if list, err := s.st.ListIncidents(ctx, store.IncidentFilter{Status: []store.Status{store.StatusOpen, store.StatusAck},
		Limit: 10, IncludeSnoozed: true}); err == nil {
		d.RecentKnown = true
		for _, i := range list {
			d.Recent = append(d.Recent, s.incidentRow(i, now))
		}
	}
	srcs, err1 := s.st.ListSources(ctx)
	stats, err2 := s.st.SourceStats(ctx)
	if err1 == nil && err2 == nil {
		d.CovKnown = true
		d.Dropped = droppedTotal(stats)
		rows, sum := buildCoverage(srcs, stats, now)
		d.Coverage = sum
		for _, row := range rows {
			if (row.State == FreshStale || row.State == FreshSilent || row.State == FreshNever) && len(d.Attention) < 8 {
				d.Attention = append(d.Attention, row)
			}
		}
	}
	d.Conns = s.ConnStats()
	if sizes, err := s.storageSizes(ctx); err == nil {
		d.StoreKnown, d.Sizes = true, sizes
	}
	p := s.newPage(r, c, "Overview")
	p.Nav, p.Data = "home", d
	s.render(w, r, http.StatusOK, "dashboard", p)
}

// storageSizes is the database's size as the dashboard and the settings
// page show it. The cap (Retention.MaxBytes) bounds the pages in use, not
// the file: a file with free pages (deleted events, reused by new ones)
// plus its write-ahead log can be larger than the cap while the space in
// use is under it, so the file size is never shown against the cap.
type storageSizes struct {
	Quota bool   // Used, File and WAL are known (the store reports its maintenance sizes)
	Used  string // the pages in use: what the cap bounds
	File  string // the database file, free pages included
	WAL   string // the write-ahead log
	Disk  string // without Quota: the file plus the write-ahead log
	Cap   string // "" when there is no cap or it is unknown
}

// maintStore is implemented by stores that report their maintenance
// status, live sizes included (store.SQLite).
type maintStore interface {
	MaintStatus() store.MaintStatus
}

func (s *Server) storageSizes(ctx context.Context) (storageSizes, error) {
	var z storageSizes
	if ret, err := s.st.Retention(ctx); err == nil && ret.MaxBytes > 0 {
		z.Cap = fmtBytes(ret.MaxBytes)
	}
	if ms, ok := s.st.(maintStore); ok {
		if m := ms.MaintStatus(); !m.SpaceSizesAt.IsZero() {
			z.Quota = true
			z.Used, z.File, z.WAL = fmtBytes(max(m.SpaceUsedBytes, 0)), fmtBytes(max(m.SpaceFileBytes, 0)), fmtBytes(max(m.SpaceWALBytes, 0))
			return z, nil
		}
	}
	size, err := s.st.SizeBytes(ctx)
	if err != nil {
		return storageSizes{}, err
	}
	z.Disk = fmtBytes(size)
	return z, nil
}

func fmtBytes(n int64) string {
	const k = 1024
	switch {
	case n < 0:
		return "unknown"
	case n < k:
		return strconv.FormatInt(n, 10) + " bytes"
	case n < k*k:
		return strconv.FormatInt(n/k, 10) + " KiB"
	case n < k*k*k:
		return strconv.FormatFloat(float64(n)/(k*k), 'f', 1, 64) + " MiB"
	}
	return strconv.FormatFloat(float64(n)/(k*k*k), 'f', 2, 64) + " GiB"
}

// ---- incident list ----

// incidentQuery is the list's filter as typed, for refilling the form.
type incidentQuery struct {
	Status  string // "", "open", "acknowledged", "resolved", "all" ("" = open and acknowledged)
	MinSev  string
	Source  string
	Rule    string
	Q       string
	Snoozed bool
}

var errBadQuery = errors.New("bad query")

// oneParam returns a query parameter that may appear at most once.
func oneParam(q url.Values, key string) (string, error) {
	vs := q[key]
	switch len(vs) {
	case 0:
		return "", nil
	case 1:
		return vs[0], nil
	}
	return "", errBadQuery
}

// cleanQueryText accepts at most maxQueryLen bytes of valid UTF-8 with no
// hidden runes.
func cleanQueryText(v string) bool {
	if len(v) > maxQueryLen || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if isHidden(r) {
			return false
		}
	}
	return true
}

// ParseIncidentQuery turns the list's query string into a store filter.
// Every parameter may appear once; anything out of range is an error, never
// silently widened. limit is the page size the caller asks the store for.
func ParseIncidentQuery(q url.Values, limit int) (store.IncidentFilter, incidentQuery, error) {
	f := store.IncidentFilter{Limit: limit}
	var iq incidentQuery
	bad := false
	get := func(k string) string {
		v, err := oneParam(q, k)
		bad = bad || err != nil
		return v
	}
	st, sev, src, rule, text, before, snz := get("status"), get("severity"), get("source"), get("rule"), get("q"), get("before"), get("snoozed")
	if bad {
		return f, incidentQuery{}, errBadQuery
	}
	// Snoozing hides an incident from the working views only (the default
	// open-and-acknowledged list, and open or acknowledged alone): the
	// resolved and all filters always show snoozed incidents (RCF-4).
	switch st {
	case "":
		f.Status = []store.Status{store.StatusOpen, store.StatusAck}
	case "all":
		f.IncludeSnoozed = true
	case string(store.StatusResolved):
		f.Status, f.IncludeSnoozed = []store.Status{store.StatusResolved}, true
	case string(store.StatusOpen), string(store.StatusAck):
		f.Status = []store.Status{store.Status(st)}
	default:
		return f, incidentQuery{}, errBadQuery
	}
	iq.Status = st
	if sev != "" {
		v, ok := parseSeverity(sev)
		if !ok {
			return f, incidentQuery{}, errBadQuery
		}
		f.MinSev, iq.MinSev = v, sev
	}
	if src != "" {
		if !event.ValidID(src) {
			return f, incidentQuery{}, errBadQuery
		}
		f.Source, iq.Source = src, src
	}
	if rule != "" {
		if !event.ValidID(rule) {
			return f, incidentQuery{}, errBadQuery
		}
		f.RuleID, iq.Rule = rule, rule
	}
	if text != "" {
		if !cleanQueryText(text) {
			return f, incidentQuery{}, errBadQuery
		}
		f.Query, iq.Q = text, text
	}
	if before != "" {
		id, ok := ParseID(before)
		if !ok {
			return f, incidentQuery{}, errBadQuery
		}
		f.Before = id
	}
	switch snz {
	case "":
	case "1":
		f.IncludeSnoozed, iq.Snoozed = true, true
	default:
		return f, incidentQuery{}, errBadQuery
	}
	return f, iq, nil
}

func (iq incidentQuery) values() url.Values {
	v := url.Values{}
	set := func(k, val string) {
		if val != "" {
			v.Set(k, val)
		}
	}
	set("status", iq.Status)
	set("severity", iq.MinSev)
	set("source", iq.Source)
	set("rule", iq.Rule)
	set("q", iq.Q)
	if iq.Snoozed {
		v.Set("snoozed", "1")
	}
	return v
}

type incidentsData struct {
	Query    incidentQuery
	Rows     []incidentRow
	Older    string // URL of the next (older) page, "" = none
	Newest   string // URL of the first page when paging, "" on it
	Statuses []string
	Sevs     []string
}

func (s *Server) incidentsPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	f, iq, err := ParseIncidentQuery(r.URL.Query(), incidentPageSize+1)
	if err != nil {
		s.messageFor(w, r, c, http.StatusBadRequest, "Incidents", "That filter is not valid.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	list, err := s.st.ListIncidents(ctx, f)
	if err != nil {
		s.messageFor(w, r, c, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	now := s.now()
	d := incidentsData{Query: iq, Statuses: []string{"open", "acknowledged", "resolved", "all"}, Sevs: severityNames}
	if len(list) > incidentPageSize {
		list = list[:incidentPageSize]
		v := iq.values()
		v.Set("before", strconv.FormatInt(list[len(list)-1].ID, 10))
		d.Older = "/incidents?" + v.Encode()
	}
	if f.Before > 0 {
		d.Newest = "/incidents?" + iq.values().Encode()
	}
	d.Rows = make([]incidentRow, 0, len(list))
	for _, i := range list {
		d.Rows = append(d.Rows, s.incidentRow(i, now))
	}
	p := s.newPage(r, c, "Incidents")
	p.Nav, p.Data = "incidents", d
	s.render(w, r, http.StatusOK, "incidents", p)
}

// messageFor is message() with the signed-in user's navigation.
func (s *Server) messageFor(w http.ResponseWriter, r *http.Request, c *Ctx, status int, title, msg string) {
	p := s.newPage(r, c, title)
	p.Error = msg
	s.render(w, r, status, "message", p)
}

// ---- incident detail ----

type findingRow struct {
	At         string
	Rule       string
	Revision   uint16
	Severity   string
	Confidence string
	Title      string
	Count      int
	Source     string
	Subject    string
	Remote     string
	Evidence   int
	Pruned     int // evidence events deleted by size retention before this finding was stored
	Released   int // evidence events no longer kept as evidence since (still in event search until retention deletes them)
}

type evidenceRow struct {
	Ref      int64
	Received string
	Observed string
	Source   string
	Kind     string
	Outcome  string
	Action   string
	Host     string
	App      string
	Subject  string
	Remote   string
	Local    string
	Protocol string
	Parser   string
	Attrs    []attrRow
	// Ambiguous: the parser could read the line more than one way, so it
	// recorded no address or target (attr ambiguous=true).
	Ambiguous bool
	Raw       string
	HasRaw    bool
}

type noteRow struct {
	At     string
	Author string
	Text   string
}

type historyRow struct {
	At     string
	Actor  string
	From   string
	To     string
	Reason string
}

type incidentData struct {
	Inc          incidentRow
	Findings     []findingRow
	Evidence     []evidenceRow
	EvidenceMore bool
	// EvidenceOlder links the next (older) evidence page; EvidenceNewest
	// links back to the first page when this is not it.
	EvidenceOlder  string
	EvidenceNewest string
	RawWithheld    int // events whose raw line exists but this viewer may not see
	Notes          []noteRow
	History        []historyRow
	CanAck         bool
	CanResolve     bool
	CanReopen      bool
	Snoozes        []string
	Context        contextPanel
}

func hostPort(a string, port uint16) string {
	if a == "" {
		return ""
	}
	if port == 0 {
		return a
	}
	if strings.Contains(a, ":") {
		return "[" + a + "]:" + strconv.Itoa(int(port))
	}
	return a + ":" + strconv.Itoa(int(port))
}

func evidenceRowOf(e store.StoredEvent, admin bool) evidenceRow {
	row := evidenceRow{Ref: e.RowID, Received: fmtTime(e.Received), Observed: fmtTime(e.Observed), Source: e.Source,
		Kind: string(e.Kind), Outcome: outcomeText(e.Outcome), Action: actionText(e.Action), Host: e.Host, App: e.App,
		Subject: e.Subject, Remote: hostPort(addrText(e.RemoteAddr), e.RemotePort), Local: hostPort(addrText(e.LocalAddr), e.LocalPort),
		Protocol: e.Protocol, Parser: e.Parser + " v" + strconv.Itoa(int(e.ParserVersion))}
	row.Attrs, row.Ambiguous = attrRows(e.Attrs)
	if e.Observed.IsZero() {
		row.Observed = "not given by the source"
	}
	if len(e.Raw) > 0 && admin {
		row.Raw, row.HasRaw = rawVis(e.Raw), true
	}
	return row
}

var snoozeChoices = []string{"1h", "8h", "24h", "7d"}

func snoozeDuration(v string) (time.Duration, bool) {
	switch v {
	case "1h":
		return time.Hour, true
	case "8h":
		return 8 * time.Hour, true
	case "24h":
		return 24 * time.Hour, true
	case "7d":
		return 7 * 24 * time.Hour, true
	}
	return 0, false
}

var incidentNotices = map[string]string{
	"status": "The status was changed.",
	"note":   "The note was added.",
	"snooze": "The snooze was changed. A snoozed incident still records new findings.",
}

func (s *Server) incidentPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	notice := ""
	if v := r.URL.Query()["done"]; len(v) == 1 {
		notice = incidentNotices[v[0]]
	}
	s.incidentView(w, r, c, http.StatusOK, "", notice)
}

func (s *Server) incidentView(w http.ResponseWriter, r *http.Request, c *Ctx, status int, errMsg, notice string) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	inc, err := s.st.GetIncident(ctx, c.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.messageFor(w, r, c, http.StatusNotFound, "Incident", "There is no such incident.")
		return
	case err != nil:
		s.messageFor(w, r, c, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	var evBefore int64
	if v, ok := r.URL.Query()["evidence_before"]; ok {
		n, perr := strconv.ParseInt(firstOr(v), 10, 64)
		if len(v) != 1 || perr != nil || n < 1 || strconv.FormatInt(n, 10) != v[0] {
			s.messageFor(w, r, c, http.StatusBadRequest, "Incident", "That evidence page is not valid.")
			return
		}
		evBefore = n
	}
	ev, err := s.st.IncidentEvidence(ctx, c.ID, evBefore, evidencePageLimit+1)
	if err != nil {
		s.messageFor(w, r, c, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	now := s.now()
	admin := c.Session.Role == string(store.RoleAdmin)
	d := incidentData{Inc: s.incidentRow(inc.IncidentSummary, now), Snoozes: snoozeChoices, Context: relatedContext()}
	fl := slices.Clone(inc.FindingsList)
	slices.SortStableFunc(fl, func(a, b store.FindingRecord) int { return a.Finding.At.Compare(b.Finding.At) })
	for _, f := range fl {
		fd := f.Finding
		d.Findings = append(d.Findings, findingRow{At: fmtTime(fd.At), Rule: fd.RuleID, Revision: fd.Revision,
			Severity: fd.Severity.String(), Confidence: fd.Confidence.String(), Title: fd.Title, Count: fd.Count,
			Source: fd.Source, Subject: fd.Subject, Remote: fd.RemoteAddr, Evidence: len(fd.Evidence),
			Pruned: max(f.PrunedEvidence, 0), Released: max(f.ReleasedEvidence, 0)})
	}
	self := "/incidents/" + strconv.FormatInt(inc.ID, 10)
	if len(ev) > evidencePageLimit {
		ev, d.EvidenceMore = ev[:evidencePageLimit], true
		d.EvidenceOlder = self + "?evidence_before=" + strconv.FormatInt(ev[len(ev)-1].RowID, 10)
	}
	if evBefore > 0 {
		d.EvidenceNewest = self
	}
	for _, e := range ev {
		if len(e.Raw) > 0 && !admin {
			d.RawWithheld++
		}
		d.Evidence = append(d.Evidence, evidenceRowOf(e, admin))
	}
	for _, n := range inc.Notes {
		d.Notes = append(d.Notes, noteRow{At: fmtTime(n.At), Author: n.Author, Text: n.Text})
	}
	for _, h := range inc.History {
		d.History = append(d.History, historyRow{At: fmtTime(h.At), Actor: h.Actor, From: string(h.From), To: string(h.To), Reason: h.Reason})
	}
	switch inc.Status {
	case store.StatusOpen:
		d.CanAck, d.CanResolve = true, true
	case store.StatusAck:
		d.CanResolve, d.CanReopen = true, true
	case store.StatusResolved:
		d.CanReopen = true
	}
	p := s.newPage(r, c, "Incident #"+strconv.FormatInt(inc.ID, 10))
	p.Nav, p.Data, p.Error, p.Notice = "incidents", d, errMsg, notice
	s.render(w, r, status, "incident", p)
}

func firstOr(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

func incidentTarget(id int64) string { return "#" + strconv.FormatInt(id, 10) }

func (s *Server) afterIncidentWrite(w http.ResponseWriter, r *http.Request, id int64, done string) {
	http.Redirect(w, r, "/incidents/"+strconv.FormatInt(id, 10)+"?done="+done, http.StatusSeeOther)
}

// incidentWriteErr maps a store error from an incident write to a page.
func (s *Server) incidentWriteErr(w http.ResponseWriter, r *http.Request, c *Ctx, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.messageFor(w, r, c, http.StatusNotFound, "Incident", "There is no such incident.")
	case errors.Is(err, store.ErrConflict):
		s.incidentView(w, r, c, http.StatusConflict, msgReopenConflict, "")
	case errors.Is(err, store.ErrInvalid):
		s.incidentView(w, r, c, http.StatusBadRequest, "That change is not valid.", "")
	default:
		s.messageFor(w, r, c, http.StatusServiceUnavailable, "Unavailable", msgStore)
	}
}

// msgReopenConflict answers the store's ErrConflict on a status change: a
// resolved incident cannot be reopened or acknowledged while another
// unresolved incident tracks the same rule and group (new findings join
// only that one).
const msgReopenConflict = "Another unresolved incident already tracks this group, so this one cannot be reopened or acknowledged: new findings would join only the other one. Work on that incident instead."

func (s *Server) incidentStatusPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	to, _ := single(c.Form, "to")
	reason, ok := single(c.Form, "reason")
	if !ok {
		reason = ""
	}
	reason = strings.TrimSpace(reason)
	var action string
	switch store.Status(to) {
	case store.StatusAck:
		action = "incident.ack"
	case store.StatusResolved:
		action = "incident.resolve"
	case store.StatusOpen:
		action = "incident.reopen"
	default:
		s.incidentView(w, r, c, http.StatusBadRequest, "Choose a status.", "")
		return
	}
	if len(reason) > maxReasonLen {
		s.incidentView(w, r, c, http.StatusBadRequest, "Keep the reason under 1024 bytes.", "")
		return
	}
	if reason == "" && action != "incident.ack" {
		s.incidentView(w, r, c, http.StatusBadRequest, "Give a short reason for resolving or reopening.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	inc, err := s.st.GetIncident(ctx, c.ID)
	if err != nil {
		s.incidentWriteErr(w, r, c, err)
		return
	}
	allowed := map[store.Status][]store.Status{
		store.StatusOpen:     {store.StatusAck, store.StatusResolved},
		store.StatusAck:      {store.StatusResolved, store.StatusOpen},
		store.StatusResolved: {store.StatusOpen},
	}
	if !slices.Contains(allowed[inc.Status], store.Status(to)) {
		s.incidentView(w, r, c, http.StatusConflict, "The incident is already in that state, or cannot move there.", "")
		return
	}
	if err := s.st.SetStatus(ctx, c.ID, store.Status(to), c.Session.User, reason); err != nil {
		s.incidentWriteErr(w, r, c, err)
		return
	}
	s.audit(r, c.Session.User, c.Addr, action, incidentTarget(c.ID), string(inc.Status)+"->"+to)
	if action == "incident.resolve" && !inc.SnoozedUntil.IsZero() {
		// The store cleared the snooze in the same transaction as the
		// resolve (RCF-4); the audit log says so.
		s.audit(r, c.Session.User, c.Addr, "incident.unsnooze", incidentTarget(c.ID), "resolved")
	}
	s.afterIncidentWrite(w, r, c.ID, "status")
}

func (s *Server) incidentNotePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	text, ok := single(c.Form, "text")
	if !ok || strings.TrimSpace(text) == "" {
		s.incidentView(w, r, c, http.StatusBadRequest, "Write a note first.", "")
		return
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if len(text) > maxNoteLen {
		s.incidentView(w, r, c, http.StatusBadRequest, "Keep notes under 4096 bytes.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, err := s.st.AddNote(ctx, c.ID, c.Session.User, text); err != nil {
		s.incidentWriteErr(w, r, c, err)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "incident.note", incidentTarget(c.ID), "")
	s.afterIncidentWrite(w, r, c.ID, "note")
}

func (s *Server) incidentSnoozePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	v, _ := single(c.Form, "for")
	var until time.Time
	action, detail := "incident.unsnooze", ""
	if v != "off" {
		d, ok := snoozeDuration(v)
		if !ok {
			s.incidentView(w, r, c, http.StatusBadRequest, "Choose a snooze length from the list.", "")
			return
		}
		until, action, detail = s.now().Add(d), "incident.snooze", v
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.st.Snooze(ctx, c.ID, until, c.Session.User); err != nil {
		s.incidentWriteErr(w, r, c, err)
		return
	}
	s.audit(r, c.Session.User, c.Addr, action, incidentTarget(c.ID), detail)
	s.afterIncidentWrite(w, r, c.ID, "snooze")
}
