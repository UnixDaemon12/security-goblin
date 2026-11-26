// Package storetest provides Fake, an in-memory implementation of the full
// store.Store contract for handler and engine tests.
//
// Fake follows the contract's observable rules (validation, ErrNotFound /
// ErrConflict / ErrInvalid / ErrFull, last-admin protection, duplicate and
// conflicting events, finding grouping into open incidents, keyset
// pagination, copy-out of every returned value) closely enough that code
// tested against it should behave the same against the SQLite store.
//
// What is NOT guaranteed: durability, crash atomicity, SQLite's exact
// ordering ties, exact SizeBytes figures (an estimate is used), integrity
// checks, or performance characteristics. Backup writes a placeholder file,
// not a database. Fake is for tests only.
package storetest

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// ErrClosed is returned by every method after Close.
var ErrClosed = errors.New("storetest: store is closed")

var _ store.Store = (*Fake)(nil)

type eventKey struct{ source, id string }

type eventRec struct {
	ev   store.StoredEvent
	hash [32]byte
}

type incidentRec struct {
	inc      store.Incident
	resolved time.Time // when last resolved
	evidence map[detect.EventRef]bool
	keys     []string // finding identities recorded in this incident
}

// Fake is an in-memory store.Store. The zero value is not usable; call New.
type Fake struct {
	mu sync.Mutex
	// Now is the store's clock (audit times, created times, snooze checks).
	Now func() time.Time
	// SearchBudget, when above 0, is how many events (newest first)
	// SearchEventsPage examines before it stops with a partial page, as
	// the SQLite store does at its per-request budget.
	SearchBudget int

	closed   bool
	lineage  string
	epoch    uint32
	nextRow  int64
	events   []*eventRec
	byKey    map[eventKey]*eventRec
	incs     map[int64]*incidentRec
	nextInc  int64
	nextNote int64
	nextFind int64
	nextStat int64
	statLog  []store.StatusChangeEntry // change feed of status changes, ascending Seq
	openKey  map[string]int64
	findKeys map[string]bool // finding identities ever recorded (removed with their incident)
	// pruned holds identities of events deleted by retention (PruneEvents,
	// ApplyRetention): a finding citing one is recorded with the surviving
	// references and a pruned count, as in the SQLite store.
	pruned   map[eventKey]bool
	sources  map[string]store.Source
	stats    map[string]*store.SourceStats
	users    map[string]store.User
	nextUser int64
	tokens   map[int64]store.APIToken
	nextTok  int64
	audit    []store.AuditEntry
	settings map[string]string
	ret      store.Retention
	fail     map[string]error
	calls    map[string]int
}

// New returns an empty Fake using clock (time.Now when nil).
func New(clock func() time.Time) *Fake {
	if clock == nil {
		clock = time.Now
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return &Fake{Now: clock, lineage: hex.EncodeToString(b), epoch: 1,
		byKey: map[eventKey]*eventRec{}, incs: map[int64]*incidentRec{}, openKey: map[string]int64{}, findKeys: map[string]bool{},
		pruned:  map[eventKey]bool{},
		sources: map[string]store.Source{}, stats: map[string]*store.SourceStats{}, users: map[string]store.User{},
		tokens: map[int64]store.APIToken{}, settings: map[string]string{}, fail: map[string]error{}, calls: map[string]int{},
		ret: store.Retention{EventDays: 30, ResolvedDays: 90}}
}

// FailNext makes the next call of method (e.g. "CreateUser") return err.
func (f *Fake) FailNext(method string, err error) {
	f.mu.Lock()
	f.fail[method] = err
	f.mu.Unlock()
}

// Calls reports how many times method was called.
func (f *Fake) Calls(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[method]
}

// enter locks, records the call and returns an injected or lifecycle error.
// The caller must defer f.mu.Unlock().
func (f *Fake) enter(ctx context.Context, method string) error {
	f.mu.Lock()
	f.calls[method]++
	if f.closed {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err, ok := f.fail[method]; ok {
		delete(f.fail, method)
		return err
	}
	return nil
}

// ---- Lifecycle ----

// Close marks the store closed.
func (f *Fake) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

// Epoch returns the boot epoch.
func (f *Fake) Epoch() uint32 { return f.epoch }

// Lineage returns the random lineage id.
func (f *Fake) Lineage() string { return f.lineage }

// ---- Ingest ----

func validFinding(fd *detect.Finding) bool {
	if !event.ValidID(fd.RuleID) || fd.Revision == 0 || fd.Severity < detect.SevInfo || fd.Severity > detect.SevCritical ||
		fd.Confidence < detect.ConfLow || fd.Confidence > detect.ConfHigh || len(fd.GroupKey) == 0 || len(fd.GroupKey) > 256 ||
		len(fd.Evidence) > detect.MaxEvidence || fd.At.IsZero() || fd.Count < 0 || !utf8.ValidString(fd.Title) || len(fd.Title) > 256 ||
		len(fd.Subject) > event.MaxTextLen || len(fd.RemoteAddr) > 64 || (fd.Source != "" && !event.ValidID(fd.Source)) {
		return false
	}
	for _, r := range fd.Evidence {
		if !event.ValidID(r.Source) || !event.ValidID(r.SourceEventID) {
			return false
		}
	}
	return true
}

// findingKey is a finding's identity, as in the SQLite store: rule, group
// key and the sorted, de-duplicated evidence set; for a finding without
// evidence, rule, group key and At.
func findingKey(fd *detect.Finding) string {
	var b strings.Builder
	b.WriteString(fd.RuleID)
	b.WriteByte(0)
	b.WriteString(fd.GroupKey)
	b.WriteByte(0)
	if len(fd.Evidence) == 0 {
		b.WriteString("at:")
		b.WriteString(fd.At.UTC().Format(time.RFC3339Nano))
		return b.String()
	}
	refs := slices.Clone(fd.Evidence)
	slices.SortFunc(refs, func(x, y detect.EventRef) int {
		if c := strings.Compare(x.Source, y.Source); c != 0 {
			return c
		}
		return strings.Compare(x.SourceEventID, y.SourceEventID)
	})
	refs = slices.Compact(refs)
	for _, r := range refs {
		b.WriteString(r.Source)
		b.WriteByte(0)
		b.WriteString(r.SourceEventID)
		b.WriteByte(0)
	}
	return b.String()
}

// limitOf applies the contract's limit rule: 0 selects def, 1..max is used,
// anything else is invalid.
func limitOf(n, def, max int) (int, bool) {
	switch {
	case n == 0:
		return def, true
	case n < 0 || n > max:
		return 0, false
	}
	return n, true
}

// ApplyBatch applies events, findings and counters all or nothing.
func (f *Fake) ApplyBatch(ctx context.Context, b store.Batch) (store.BatchResult, error) {
	if err := f.enter(ctx, "ApplyBatch"); err != nil {
		f.mu.Unlock()
		return store.BatchResult{}, err
	}
	defer f.mu.Unlock()
	if len(b.Events) > store.MaxBatchEvents || len(b.Findings) > store.MaxBatchFindings || len(b.Counters) > store.MaxBatchCounters {
		return store.BatchResult{}, store.ErrInvalid
	}
	// Events and counters follow the SQLite store's rules exactly
	// (store.CheckEvent, store.CheckCounter), and finding times must be in
	// the trusted range, so a test against the Fake cannot pass with
	// events, times or evidence the real store refuses. Finding display
	// text is checked more loosely than SQLite does on purpose, so web
	// tests can feed hostile titles and check the escaping.
	for i := range b.Events {
		if store.CheckEvent(&b.Events[i]) != nil {
			return store.BatchResult{}, store.ErrInvalid
		}
	}
	for i := range b.Findings {
		if !validFinding(&b.Findings[i]) || !store.TrustedTimeOK(b.Findings[i].At) {
			return store.BatchResult{}, store.ErrInvalid
		}
	}
	for i, c := range b.Counters {
		if !event.ValidID(c.Source) || store.CheckCounter(&b.Counters[i]) != nil {
			return store.BatchResult{}, store.ErrInvalid
		}
	}
	// Evidence must name a stored event or one in this batch, as in the
	// SQLite store; checked before anything is written (all or nothing).
	if len(b.Findings) > 0 {
		inBatch := make(map[eventKey]bool, len(b.Events))
		for i := range b.Events {
			inBatch[eventKey{b.Events[i].Source, b.Events[i].SourceEventID}] = true
		}
		for i := range b.Findings {
			for _, r := range b.Findings[i].Evidence {
				k := eventKey{r.Source, r.SourceEventID}
				if _, ok := f.byKey[k]; !ok && !inBatch[k] && !f.pruned[k] {
					return store.BatchResult{}, store.ErrInvalid
				}
			}
		}
	}
	if f.ret.MaxBytes > 0 && len(b.Events) > 0 && f.sizeLocked() >= f.ret.MaxBytes {
		return store.BatchResult{}, store.ErrFull
	}
	var res store.BatchResult
	seen := map[eventKey][32]byte{}
	for i := range b.Events {
		e := b.Events[i]
		k := eventKey{e.Source, e.SourceEventID}
		h := e.ContentHash()
		if prev, ok := f.byKey[k]; ok {
			if prev.hash == h {
				res.Duplicates++
			} else {
				res.Conflicts++
			}
			continue
		}
		if ph, ok := seen[k]; ok {
			if ph == h {
				res.Duplicates++
			} else {
				res.Conflicts++
			}
			continue
		}
		seen[k] = h
		f.nextRow++
		e.Attrs = slices.Clone(e.Attrs)
		e.Raw = slices.Clone(e.Raw)
		rec := &eventRec{ev: store.StoredEvent{RowID: f.nextRow, Event: e}, hash: h}
		f.events = append(f.events, rec)
		f.byKey[k] = rec
		res.Inserted++
	}
	now := f.Now()
	updated := map[int64]bool{}
	created := map[int64]bool{}
	for i := range b.Findings {
		fd := b.Findings[i]
		fd.Evidence = slices.Clone(fd.Evidence)
		fk := findingKey(&fd)
		if f.findKeys[fk] {
			continue // identical finding already recorded
		}
		// References whose event retention deleted are counted, not
		// linked (the SQLite store's pruned evidence).
		pruned := 0
		fd.Evidence = slices.DeleteFunc(fd.Evidence, func(r detect.EventRef) bool {
			k := eventKey{r.Source, r.SourceEventID}
			if _, ok := f.byKey[k]; !ok && f.pruned[k] {
				pruned++
				return true
			}
			return false
		})
		if f.evidenceCoveredLocked(&fd) {
			continue // re-report of evidence already recorded for this rule and group
		}
		f.findKeys[fk] = true
		gk := fd.RuleID + "\x00" + fd.GroupKey
		if id, ok := f.openKey[gk]; ok {
			ir := f.incs[id]
			ir.keys = append(ir.keys, fk)
			if fd.Severity > ir.inc.Severity && f.snoozedLocked(ir.inc.IncidentSummary) {
				// A severity raise ends the snooze, as in the SQLite store.
				ir.inc.SnoozedUntil = time.Time{}
				f.recordStatusLocked(ir, now, "system", ir.inc.Status, ir.inc.Status, store.SnoozeEndedReason)
				f.audit = append(f.audit, store.AuditEntry{ID: int64(len(f.audit) + 1), At: now, Actor: "system",
					Action: "incident.unsnooze", Target: "#" + strconv.FormatInt(id, 10), Detail: "severity raised"})
			}
			f.addFindingLocked(ir, fd, now, pruned)
			if !created[id] {
				updated[id] = true
			}
			continue
		}
		f.nextInc++
		id := f.nextInc
		ir := &incidentRec{evidence: map[detect.EventRef]bool{}, keys: []string{fk}}
		ir.inc.IncidentSummary = store.IncidentSummary{ID: id, RuleID: fd.RuleID, Title: fd.Title, Severity: fd.Severity,
			Confidence: fd.Confidence, Status: store.StatusOpen, Opened: fd.At, LastSeen: fd.At, Source: fd.Source,
			Subject: fd.Subject, RemoteAddr: fd.RemoteAddr, GroupKey: fd.GroupKey}
		f.incs[id] = ir
		f.openKey[gk] = id
		f.addFindingLocked(ir, fd, now, pruned)
		created[id] = true
		res.NewIncidents = append(res.NewIncidents, id)
	}
	for id := range updated {
		res.Updated = append(res.Updated, id)
	}
	slices.Sort(res.Updated)
	for _, c := range b.Counters {
		st := f.stats[c.Source]
		if st == nil {
			st = &store.SourceStats{Source: c.Source}
			st.Totals.Source = c.Source
			f.stats[c.Source] = st
		}
		t := &st.Totals
		t.Parsed += c.Parsed
		t.Ignored += c.Ignored
		t.Unsupported += c.Unsupported
		t.Malformed += c.Malformed
		t.Oversize += c.Oversize
		t.Dropped += c.Dropped
		t.Refused += c.Refused
		if c.LastReceipt.After(st.LastReceipt) {
			st.LastReceipt = c.LastReceipt
			t.LastReceipt = c.LastReceipt
		}
	}
	return res, nil
}

// evidenceCoveredLocked reports whether every evidence event of fd is
// already evidence of an incident with the same rule and group key, as in
// the SQLite store.
func (f *Fake) evidenceCoveredLocked(fd *detect.Finding) bool {
	if len(fd.Evidence) == 0 {
		return false
	}
	for _, r := range fd.Evidence {
		found := false
		for _, ir := range f.incs {
			if ir.inc.RuleID == fd.RuleID && ir.inc.GroupKey == fd.GroupKey && ir.evidence[r] {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (f *Fake) addFindingLocked(ir *incidentRec, fd detect.Finding, now time.Time, pruned int) {
	f.nextFind++
	ir.inc.FindingsList = append(ir.inc.FindingsList, store.FindingRecord{ID: f.nextFind, Finding: fd, Recorded: now, PrunedEvidence: pruned})
	ir.inc.PrunedEvidence += pruned
	ir.inc.Findings = len(ir.inc.FindingsList)
	if ir.inc.Status == store.StatusAck {
		ir.inc.NewSinceAck++
	}
	if fd.Severity > ir.inc.Severity {
		ir.inc.Severity = fd.Severity
	}
	if fd.Confidence > ir.inc.Confidence {
		ir.inc.Confidence = fd.Confidence
	}
	if fd.At.After(ir.inc.LastSeen) {
		ir.inc.LastSeen = fd.At
	}
	for _, r := range fd.Evidence {
		ir.evidence[r] = true
	}
	ir.inc.Events = len(ir.evidence)
}

// RecentEvents returns events received at or after since, in receipt order.
func (f *Fake) RecentEvents(ctx context.Context, since time.Time, limit int) ([]store.StoredEvent, error) {
	if err := f.enter(ctx, "RecentEvents"); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	defer f.mu.Unlock()
	limit, ok := limitOf(limit, store.MaxRecentEvents, store.MaxRecentEvents)
	if !ok {
		return nil, store.ErrInvalid
	}
	var out []store.StoredEvent
	for _, r := range f.events {
		if !r.ev.Received.Before(since) {
			out = append(out, copyEvent(r.ev))
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func copyEvent(e store.StoredEvent) store.StoredEvent {
	e.Attrs = slices.Clone(e.Attrs)
	e.Raw = slices.Clone(e.Raw)
	return e
}

// ---- Incidents ----

func (f *Fake) snoozedLocked(s store.IncidentSummary) bool {
	return !s.SnoozedUntil.IsZero() && s.SnoozedUntil.After(f.Now())
}

func validStatus(s store.Status) bool {
	return s == store.StatusOpen || s == store.StatusAck || s == store.StatusResolved
}

// ListIncidents lists incidents newest first with keyset pagination.
func (f *Fake) ListIncidents(ctx context.Context, flt store.IncidentFilter) ([]store.IncidentSummary, error) {
	if err := f.enter(ctx, "ListIncidents"); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	defer f.mu.Unlock()
	limit, ok := limitOf(flt.Limit, 50, store.MaxIncidentPage)
	if !ok || flt.Before < 0 || len(flt.Query) > 128 || len(flt.Status) > 3 || len(flt.GroupKey) > 256 {
		return nil, store.ErrInvalid
	}
	flt.Limit = limit
	for _, s := range flt.Status {
		if !validStatus(s) {
			return nil, store.ErrInvalid
		}
	}
	ids := make([]int64, 0, len(f.incs))
	for id := range f.incs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	slices.Reverse(ids)
	var out []store.IncidentSummary
	q := strings.ToLower(flt.Query)
	for _, id := range ids {
		if flt.Before > 0 && id >= flt.Before {
			continue
		}
		s := f.incs[id].inc.IncidentSummary
		switch {
		case len(flt.Status) > 0 && !slices.Contains(flt.Status, s.Status),
			s.Severity < flt.MinSev,
			flt.Source != "" && s.Source != flt.Source,
			flt.RuleID != "" && s.RuleID != flt.RuleID,
			flt.GroupKey != "" && s.GroupKey != flt.GroupKey,
			q != "" && !strings.Contains(strings.ToLower(s.Subject), q) && !strings.Contains(strings.ToLower(s.RemoteAddr), q) && !strings.Contains(strings.ToLower(s.Title), q),
			!flt.IncludeSnoozed && f.snoozedLocked(s):
			continue
		}
		out = append(out, s)
		if len(out) == flt.Limit {
			break
		}
	}
	return out, nil
}

// GetIncident returns a deep copy of one incident.
func (f *Fake) GetIncident(ctx context.Context, id int64) (store.Incident, error) {
	if err := f.enter(ctx, "GetIncident"); err != nil {
		f.mu.Unlock()
		return store.Incident{}, err
	}
	defer f.mu.Unlock()
	ir, ok := f.incs[id]
	if !ok {
		return store.Incident{}, store.ErrNotFound
	}
	out := ir.inc
	out.FindingsList = slices.Clone(out.FindingsList)
	for i := range out.FindingsList {
		out.FindingsList[i].Finding.Evidence = slices.Clone(out.FindingsList[i].Finding.Evidence)
	}
	out.Notes = slices.Clone(out.Notes)
	out.History = slices.Clone(out.History)
	return out, nil
}

// IncidentEvidence returns stored events referenced by the incident's
// findings, newest first by RowID, as in the SQLite store; before > 0
// returns only events with RowID < before.
func (f *Fake) IncidentEvidence(ctx context.Context, id, before int64, limit int) ([]store.StoredEvent, error) {
	if err := f.enter(ctx, "IncidentEvidence"); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	defer f.mu.Unlock()
	limit, ok := limitOf(limit, 100, store.MaxEvidencePage)
	if !ok || before < 0 {
		return nil, store.ErrInvalid
	}
	ir, ok := f.incs[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	var out []store.StoredEvent
	for i := len(f.events) - 1; i >= 0; i-- {
		r := f.events[i]
		if before > 0 && r.ev.RowID >= before {
			continue
		}
		if ir.evidence[detect.EventRef{Source: r.ev.Source, SourceEventID: r.ev.SourceEventID}] {
			out = append(out, copyEvent(r.ev))
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func validActor(a string) bool { return a != "" && len(a) <= 128 && utf8.ValidString(a) }

// SetStatus changes an incident's status and records the change.
func (f *Fake) SetStatus(ctx context.Context, id int64, to store.Status, actor, reason string) error {
	if err := f.enter(ctx, "SetStatus"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	if !validStatus(to) || !validActor(actor) || len(reason) > 1024 || !utf8.ValidString(reason) {
		return store.ErrInvalid
	}
	ir, ok := f.incs[id]
	if !ok {
		return store.ErrNotFound
	}
	from := ir.inc.Status
	if from == to {
		return nil
	}
	gk := ir.inc.RuleID + "\x00" + f.groupKeyLocked(ir)
	if from == store.StatusResolved {
		if other, taken := f.openKey[gk]; taken && other != id {
			return store.ErrConflict // another open incident took this group
		}
		f.openKey[gk] = id
	}
	if to == store.StatusResolved {
		if f.openKey[gk] == id {
			delete(f.openKey, gk)
		}
		ir.resolved = f.Now()
		ir.inc.SnoozedUntil = time.Time{} // as the SQLite store: resolving clears the snooze
	}
	ir.inc.Status = to
	ir.inc.NewSinceAck = 0
	f.recordStatusLocked(ir, f.Now(), actor, from, to, reason)
	return nil
}

func (f *Fake) recordStatusLocked(ir *incidentRec, at time.Time, actor string, from, to store.Status, reason string) {
	ir.inc.History = append(ir.inc.History, store.StatusChange{At: at, Actor: actor, From: from, To: to, Reason: reason})
	f.nextStat++
	f.statLog = append(f.statLog, store.StatusChangeEntry{Seq: f.nextStat, IncidentID: ir.inc.ID, At: at, Actor: actor, From: from, To: to})
}

// Changes returns one page of the change feed, following the SQLite
// store's rules (ids in commit order; Raised against earlier findings).
func (f *Fake) Changes(ctx context.Context, afterFinding, afterStatus int64, limit int) (store.Changes, error) {
	if err := f.enter(ctx, "Changes"); err != nil {
		f.mu.Unlock()
		return store.Changes{}, err
	}
	defer f.mu.Unlock()
	n, ok := limitOf(limit, store.MaxChangePage, store.MaxChangePage)
	if !ok || afterFinding < 0 || afterStatus < 0 {
		return store.Changes{}, store.ErrInvalid
	}
	out := store.Changes{FindingsHigh: afterFinding, StatusHigh: afterStatus, Incidents: map[int64]store.IncidentSummary{}}
	type rec struct {
		fc  store.FindingChange
		inc *incidentRec
	}
	var all []rec
	for _, ir := range f.incs {
		for _, fr := range ir.inc.FindingsList {
			if fr.ID > afterFinding {
				all = append(all, rec{store.FindingChange{Seq: fr.ID, IncidentID: ir.inc.ID, Severity: fr.Finding.Severity}, ir})
			}
		}
	}
	slices.SortFunc(all, func(a, b rec) int { return int(min(max(a.fc.Seq-b.fc.Seq, -1), 1)) })
	if len(all) > n {
		all = all[:n]
	}
	for _, r := range all {
		earlier, atOrAbove := false, false
		for _, fr := range r.inc.inc.FindingsList {
			if fr.ID < r.fc.Seq {
				earlier = true
				atOrAbove = atOrAbove || fr.Finding.Severity >= r.fc.Severity
			}
		}
		r.fc.Raised = earlier && !atOrAbove
		out.Findings = append(out.Findings, r.fc)
		if r.fc.Raised {
			out.Incidents[r.inc.inc.ID] = r.inc.inc.IncidentSummary
		}
	}
	if len(out.Findings) > 0 {
		out.FindingsHigh = out.Findings[len(out.Findings)-1].Seq
	}
	out.FindingsMore = len(out.Findings) == n
	for _, c := range f.statLog {
		if c.Seq <= afterStatus {
			continue
		}
		out.Status = append(out.Status, c)
		if c.From == store.StatusResolved && c.To != store.StatusResolved {
			if ir, ok := f.incs[c.IncidentID]; ok {
				out.Incidents[c.IncidentID] = ir.inc.IncidentSummary
			}
		}
		if len(out.Status) == n {
			break
		}
	}
	if len(out.Status) > 0 {
		out.StatusHigh = out.Status[len(out.Status)-1].Seq
	}
	out.StatusMore = len(out.Status) == n
	return out, nil
}

// ChangeSeqAt returns the highest finding and status-change sequences
// recorded at or before t.
func (f *Fake) ChangeSeqAt(ctx context.Context, t time.Time) (int64, int64, error) {
	if err := f.enter(ctx, "ChangeSeqAt"); err != nil {
		f.mu.Unlock()
		return 0, 0, err
	}
	defer f.mu.Unlock()
	var fs, ss int64
	for _, ir := range f.incs {
		for _, fr := range ir.inc.FindingsList {
			if !fr.Recorded.After(t) {
				fs = max(fs, fr.ID)
			}
		}
	}
	for _, c := range f.statLog {
		if !c.At.After(t) {
			ss = max(ss, c.Seq)
		}
	}
	return fs, ss, nil
}

// ChangeMarks returns the highest finding, status-change and incident ids
// and, with a non-zero t, the at-least-once floors at t, as
// store.SQLite.ChangeMarks does.
func (f *Fake) ChangeMarks(ctx context.Context, t time.Time) (store.ChangeMarks, error) {
	if err := f.enter(ctx, "ChangeMarks"); err != nil {
		f.mu.Unlock()
		return store.ChangeMarks{}, err
	}
	defer f.mu.Unlock()
	var m store.ChangeMarks
	minF, minS := int64(0), int64(0)
	for id, ir := range f.incs {
		m.IncidentHigh = max(m.IncidentHigh, id)
		for _, fr := range ir.inc.FindingsList {
			m.FindingHigh = max(m.FindingHigh, fr.ID)
			if fr.Recorded.After(t) && (minF == 0 || fr.ID < minF) {
				minF = fr.ID
			}
		}
	}
	for _, c := range f.statLog {
		m.StatusHigh = max(m.StatusHigh, c.Seq)
		if c.At.After(t) && (minS == 0 || c.Seq < minS) {
			minS = c.Seq
		}
	}
	if t.IsZero() {
		return m, nil
	}
	m.FindingFloor, m.StatusFloor = m.FindingHigh, m.StatusHigh
	if minF > 0 {
		m.FindingFloor = minF - 1
	}
	if minS > 0 {
		m.StatusFloor = minS - 1
	}
	return m, nil
}

// PruneEvents deletes the given events as size-based retention would:
// events that are evidence of a stored incident are kept. Deleted events
// are remembered, so a later finding citing one is recorded with a pruned
// count. It returns how many were deleted. Test helper; not part of
// store.Store.
func (f *Fake) PruneEvents(refs ...detect.EventRef) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	drop := map[eventKey]bool{}
	for _, r := range refs {
		k := eventKey{r.Source, r.SourceEventID}
		if _, ok := f.byKey[k]; !ok {
			continue
		}
		protected := false
		for _, ir := range f.incs {
			if ir.evidence[r] {
				protected = true
				break
			}
		}
		if !protected {
			drop[k] = true
		}
	}
	if len(drop) == 0 {
		return 0
	}
	kept := f.events[:0]
	for _, r := range f.events {
		k := eventKey{r.ev.Source, r.ev.SourceEventID}
		if drop[k] {
			delete(f.byKey, k)
			f.pruned[k] = true
			continue
		}
		kept = append(kept, r)
	}
	clear(f.events[len(kept):])
	f.events = kept
	return len(drop)
}

func (f *Fake) groupKeyLocked(ir *incidentRec) string {
	if len(ir.inc.FindingsList) == 0 {
		return ""
	}
	return ir.inc.FindingsList[0].Finding.GroupKey
}

// AddNote adds a note (1..4096 bytes of valid UTF-8).
func (f *Fake) AddNote(ctx context.Context, id int64, author, text string) (store.Note, error) {
	if err := f.enter(ctx, "AddNote"); err != nil {
		f.mu.Unlock()
		return store.Note{}, err
	}
	defer f.mu.Unlock()
	if !validActor(author) || len(text) == 0 || len(text) > 4096 || !utf8.ValidString(text) {
		return store.Note{}, store.ErrInvalid
	}
	ir, ok := f.incs[id]
	if !ok {
		return store.Note{}, store.ErrNotFound
	}
	f.nextNote++
	n := store.Note{ID: f.nextNote, At: f.Now(), Author: author, Text: text}
	ir.inc.Notes = append(ir.inc.Notes, n)
	return n, nil
}

// Snooze sets or clears (zero until) an incident's snooze.
func (f *Fake) Snooze(ctx context.Context, id int64, until time.Time, actor string) error {
	if err := f.enter(ctx, "Snooze"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	if !validActor(actor) {
		return store.ErrInvalid
	}
	ir, ok := f.incs[id]
	if !ok {
		return store.ErrNotFound
	}
	ir.inc.SnoozedUntil = until
	return nil
}

// CountOpen counts unresolved incidents by severity.
func (f *Fake) CountOpen(ctx context.Context) (map[detect.Severity]int, error) {
	if err := f.enter(ctx, "CountOpen"); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	defer f.mu.Unlock()
	out := map[detect.Severity]int{}
	for _, ir := range f.incs {
		if ir.inc.Status != store.StatusResolved {
			out[ir.inc.Severity]++
		}
	}
	return out, nil
}

// ---- Events ----

// SearchEvents returns events newest first (by row id) with keyset
// pagination on RowID.
func (f *Fake) SearchEvents(ctx context.Context, flt store.EventFilter) ([]store.StoredEvent, error) {
	p, err := f.SearchEventsPage(ctx, flt)
	return p.Events, err
}

// SearchEventsPage is SearchEvents with the partial-page report (see
// Fake.SearchBudget).
func (f *Fake) SearchEventsPage(ctx context.Context, flt store.EventFilter) (store.EventPage, error) {
	if err := f.enter(ctx, "SearchEvents"); err != nil {
		f.mu.Unlock()
		return store.EventPage{}, err
	}
	defer f.mu.Unlock()
	out, next, err := f.searchEvents(flt)
	if err != nil {
		return store.EventPage{}, err
	}
	return store.EventPage{Events: out, Partial: next > 0, Next: next}, nil
}

func (f *Fake) searchEvents(flt store.EventFilter) ([]store.StoredEvent, int64, error) {
	limit, ok := limitOf(flt.Limit, 100, store.MaxEventPage)
	if !ok || flt.BeforeID < 0 || (flt.Kind != "" && !event.ValidKind(flt.Kind)) ||
		len(flt.Subject) > event.MaxTextLen || (flt.Source != "" && !event.ValidID(flt.Source)) {
		return nil, 0, store.ErrInvalid
	}
	var pfx netip.Prefix
	if flt.Remote != "" {
		if a, err := netip.ParseAddr(flt.Remote); err == nil {
			pfx = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		} else if p, err := netip.ParsePrefix(flt.Remote); err == nil {
			pfx = p.Masked()
		} else {
			return nil, 0, store.ErrInvalid
		}
	}
	var out []store.StoredEvent
	examined := 0
	for i := len(f.events) - 1; i >= 0; i-- {
		e := f.events[i].ev
		if flt.BeforeID > 0 && e.RowID >= flt.BeforeID {
			continue
		}
		if f.SearchBudget > 0 && examined == f.SearchBudget {
			return out, f.events[i+1].ev.RowID, nil
		}
		examined++
		switch {
		case flt.BeforeID > 0 && e.RowID >= flt.BeforeID,
			flt.Source != "" && e.Source != flt.Source,
			flt.Kind != "" && e.Kind != flt.Kind,
			flt.Subject != "" && e.Subject != flt.Subject,
			pfx.IsValid() && !(e.RemoteAddr.IsValid() && pfx.Contains(e.RemoteAddr.Unmap())),
			!flt.Since.IsZero() && e.Received.Before(flt.Since),
			!flt.Until.IsZero() && !e.Received.Before(flt.Until):
			continue
		}
		out = append(out, copyEvent(e))
		if len(out) == limit {
			break
		}
	}
	return out, 0, nil
}

// ---- Sources ----

func validSourceType(t store.SourceType) bool {
	switch t {
	case store.SourceSyslogUDP, store.SourceSyslogTCP, store.SourceSyslogTLS, store.SourceHTTP, store.SourceFile:
		return true
	}
	return false
}

func copySource(s store.Source) store.Source {
	s.Parsers = slices.Clone(s.Parsers)
	s.AllowCIDRs = slices.Clone(s.AllowCIDRs)
	s.TokenHash = slices.Clone(s.TokenHash)
	return s
}

// ListSources lists sources sorted by ID.
func (f *Fake) ListSources(ctx context.Context) ([]store.Source, error) {
	if err := f.enter(ctx, "ListSources"); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	defer f.mu.Unlock()
	out := make([]store.Source, 0, len(f.sources))
	for _, s := range f.sources {
		out = append(out, copySource(s))
	}
	slices.SortFunc(out, func(a, b store.Source) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// GetSource returns one source.
func (f *Fake) GetSource(ctx context.Context, id string) (store.Source, error) {
	if err := f.enter(ctx, "GetSource"); err != nil {
		f.mu.Unlock()
		return store.Source{}, err
	}
	defer f.mu.Unlock()
	s, ok := f.sources[id]
	if !ok {
		return store.Source{}, store.ErrNotFound
	}
	return copySource(s), nil
}

// PutSource creates or updates a source.
func (f *Fake) PutSource(ctx context.Context, s store.Source) error {
	if err := f.enter(ctx, "PutSource"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	if !event.ValidID(s.ID) || !validSourceType(s.Type) || len(s.Name) > 128 || !utf8.ValidString(s.Name) ||
		len(s.Parsers) > 16 || len(s.AllowCIDRs) > 256 || s.ExpectedEvery < 0 ||
		(s.Type == store.SourceHTTP && len(s.TokenHash) != 0 && len(s.TokenHash) != 32) ||
		(s.Type == store.SourceFile && s.FilePath == "") {
		return store.ErrInvalid
	}
	for _, c := range s.AllowCIDRs {
		if _, err := netip.ParsePrefix(c); err != nil {
			return store.ErrInvalid
		}
	}
	now := f.Now()
	if prev, ok := f.sources[s.ID]; ok {
		s.Created = prev.Created
	} else {
		s.Created = now
	}
	s.Updated = now
	f.sources[s.ID] = copySource(s)
	return nil
}

// DeleteSource deletes a source.
func (f *Fake) DeleteSource(ctx context.Context, id string) error {
	if err := f.enter(ctx, "DeleteSource"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	if _, ok := f.sources[id]; !ok {
		return store.ErrNotFound
	}
	delete(f.sources, id)
	return nil
}

// SourceStats returns lifetime counters per source, sorted by source.
func (f *Fake) SourceStats(ctx context.Context) ([]store.SourceStats, error) {
	if err := f.enter(ctx, "SourceStats"); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	defer f.mu.Unlock()
	cut := f.Now().Add(-24 * time.Hour)
	out := make([]store.SourceStats, 0, len(f.stats))
	for _, st := range f.stats {
		s := *st
		s.Events24h = 0
		for _, r := range f.events {
			if r.ev.Source == s.Source && !r.ev.Received.Before(cut) {
				s.Events24h++
			}
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b store.SourceStats) int { return strings.Compare(a.Source, b.Source) })
	return out, nil
}

// ---- Users and tokens ----

// ValidUserName reports whether name is 1..64 of [a-z0-9._-].
func ValidUserName(name string) bool {
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validRole(r store.Role) bool { return r == store.RoleAdmin || r == store.RoleViewer }

func (f *Fake) enabledAdminsLocked() int {
	n := 0
	for _, u := range f.users {
		if u.Role == store.RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}

// ListUsers lists users sorted by name.
func (f *Fake) ListUsers(ctx context.Context) ([]store.User, error) {
	if err := f.enter(ctx, "ListUsers"); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	defer f.mu.Unlock()
	out := make([]store.User, 0, len(f.users))
	for _, u := range f.users {
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b store.User) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// GetUser returns one user.
func (f *Fake) GetUser(ctx context.Context, name string) (store.User, error) {
	if err := f.enter(ctx, "GetUser"); err != nil {
		f.mu.Unlock()
		return store.User{}, err
	}
	defer f.mu.Unlock()
	u, ok := f.users[name]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	return u, nil
}

// CreateUser creates a user; ErrConflict if the name exists.
func (f *Fake) CreateUser(ctx context.Context, u store.User) (store.User, error) {
	if err := f.enter(ctx, "CreateUser"); err != nil {
		f.mu.Unlock()
		return store.User{}, err
	}
	defer f.mu.Unlock()
	if !ValidUserName(u.Name) || !validRole(u.Role) || u.PassHash == "" || len(u.PassHash) > 512 {
		return store.User{}, store.ErrInvalid
	}
	if _, ok := f.users[u.Name]; ok {
		return store.User{}, store.ErrConflict
	}
	f.nextUser++
	u.ID = f.nextUser
	now := f.Now()
	u.Created = now
	if u.PasswordSet.IsZero() {
		u.PasswordSet = now
	}
	f.users[u.Name] = u
	return u, nil
}

// UpdateUser replaces the user with u.Name (role, hash, disabled,
// PasswordSet). As the contract requires, it refuses with ErrConflict a
// change that would leave no enabled admin. Unlike the SQLite store it
// looks the user up by name, not ID, so it cannot rename.
func (f *Fake) UpdateUser(ctx context.Context, u store.User) error {
	if err := f.enter(ctx, "UpdateUser"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	prev, ok := f.users[u.Name]
	if !ok {
		return store.ErrNotFound
	}
	if !validRole(u.Role) || u.PassHash == "" || len(u.PassHash) > 512 {
		return store.ErrInvalid
	}
	wasAdmin := prev.Role == store.RoleAdmin && !prev.Disabled
	isAdmin := u.Role == store.RoleAdmin && !u.Disabled
	if wasAdmin && !isAdmin && f.enabledAdminsLocked() <= 1 {
		return store.ErrConflict
	}
	u.ID, u.Created = prev.ID, prev.Created
	if u.PasswordSet.IsZero() {
		u.PasswordSet = prev.PasswordSet
	}
	f.users[u.Name] = u
	return nil
}

// CreateFirstAdmin creates u only while no user exists (ErrConflict
// otherwise); u must be an enabled admin (ErrInvalid otherwise).
func (f *Fake) CreateFirstAdmin(ctx context.Context, u store.User) (store.User, error) {
	if err := f.enter(ctx, "CreateFirstAdmin"); err != nil {
		f.mu.Unlock()
		return store.User{}, err
	}
	defer f.mu.Unlock()
	if !ValidUserName(u.Name) || u.Role != store.RoleAdmin || u.Disabled || u.PassHash == "" || len(u.PassHash) > 512 {
		return store.User{}, store.ErrInvalid
	}
	if len(f.users) != 0 {
		return store.User{}, store.ErrConflict
	}
	f.nextUser++
	u.ID = f.nextUser
	now := f.Now()
	u.Created, u.PasswordSet = now, now
	f.users[u.Name] = u
	return u, nil
}

// DeleteUser deletes a user; ErrConflict for the last enabled admin.
func (f *Fake) DeleteUser(ctx context.Context, name string) error {
	if err := f.enter(ctx, "DeleteUser"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	u, ok := f.users[name]
	if !ok {
		return store.ErrNotFound
	}
	if u.Role == store.RoleAdmin && !u.Disabled && f.enabledAdminsLocked() <= 1 {
		return store.ErrConflict
	}
	delete(f.users, name)
	return nil
}

// UserCount counts users, enabled or not.
func (f *Fake) UserCount(ctx context.Context) (int, error) {
	if err := f.enter(ctx, "UserCount"); err != nil {
		f.mu.Unlock()
		return 0, err
	}
	defer f.mu.Unlock()
	return len(f.users), nil
}

func validScope(s store.Scope) bool {
	return s == store.ScopeReadIncidents || s == store.ScopeReadCoverage || s == store.ScopeReadEvents
}

func copyToken(t store.APIToken) store.APIToken {
	t.Hash = slices.Clone(t.Hash)
	t.Scopes = slices.Clone(t.Scopes)
	return t
}

// ListTokens lists tokens by ID.
func (f *Fake) ListTokens(ctx context.Context) ([]store.APIToken, error) {
	if err := f.enter(ctx, "ListTokens"); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	defer f.mu.Unlock()
	out := make([]store.APIToken, 0, len(f.tokens))
	for _, t := range f.tokens {
		out = append(out, copyToken(t))
	}
	slices.SortFunc(out, func(a, b store.APIToken) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

// CreateToken stores a token (hash only); ErrConflict for a duplicate hash.
func (f *Fake) CreateToken(ctx context.Context, t store.APIToken) (store.APIToken, error) {
	if err := f.enter(ctx, "CreateToken"); err != nil {
		f.mu.Unlock()
		return store.APIToken{}, err
	}
	defer f.mu.Unlock()
	if len(t.Hash) != 32 || t.Name == "" || len(t.Name) > 64 || !utf8.ValidString(t.Name) || len(t.Scopes) == 0 || len(t.Scopes) > 8 {
		return store.APIToken{}, store.ErrInvalid
	}
	for _, s := range t.Scopes {
		if !validScope(s) {
			return store.APIToken{}, store.ErrInvalid
		}
	}
	for _, o := range f.tokens {
		if string(o.Hash) == string(t.Hash) {
			return store.APIToken{}, store.ErrConflict
		}
	}
	f.nextTok++
	t.ID = f.nextTok
	t.Created = f.Now()
	t.LastUsed = time.Time{}
	t.Revoked = false
	f.tokens[t.ID] = copyToken(t)
	return copyToken(t), nil
}

// TokenByHash finds a token by its SHA-256 hash. Revoked and expired tokens
// are ErrNotFound, as the contract requires.
func (f *Fake) TokenByHash(ctx context.Context, hash []byte) (store.APIToken, error) {
	if err := f.enter(ctx, "TokenByHash"); err != nil {
		f.mu.Unlock()
		return store.APIToken{}, err
	}
	defer f.mu.Unlock()
	if len(hash) != 32 {
		return store.APIToken{}, store.ErrNotFound
	}
	for _, t := range f.tokens {
		if string(t.Hash) == string(hash) {
			if t.Revoked || (!t.Expires.IsZero() && !t.Expires.After(f.Now())) {
				return store.APIToken{}, store.ErrNotFound
			}
			return copyToken(t), nil
		}
	}
	return store.APIToken{}, store.ErrNotFound
}

// RevokeToken marks a token revoked.
func (f *Fake) RevokeToken(ctx context.Context, id int64) error {
	if err := f.enter(ctx, "RevokeToken"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	t, ok := f.tokens[id]
	if !ok {
		return store.ErrNotFound
	}
	t.Revoked = true
	f.tokens[id] = t
	return nil
}

// TouchToken records a token's last use.
func (f *Fake) TouchToken(ctx context.Context, id int64, at time.Time) error {
	if err := f.enter(ctx, "TouchToken"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	t, ok := f.tokens[id]
	if !ok {
		return store.ErrNotFound
	}
	t.LastUsed = at
	f.tokens[id] = t
	return nil
}

// ---- Audit ----

// Audit appends an entry. Fields are bounded; an empty Action or Actor is
// invalid. There is no update or delete path.
func (f *Fake) Audit(ctx context.Context, e store.AuditEntry) error {
	if err := f.enter(ctx, "Audit"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	if !validActor(e.Actor) || e.Action == "" || len(e.Action) > 64 || len(e.Addr) > 64 || len(e.Target) > 256 ||
		len(e.Detail) > 256 || !utf8.ValidString(e.Target) || !utf8.ValidString(e.Detail) || !utf8.ValidString(e.Action) {
		return store.ErrInvalid
	}
	e.ID = int64(len(f.audit)) + 1
	if e.At.IsZero() {
		e.At = f.Now()
	}
	f.audit = append(f.audit, e)
	return nil
}

// ListAudit lists entries newest first with keyset pagination.
func (f *Fake) ListAudit(ctx context.Context, flt store.AuditFilter) ([]store.AuditEntry, error) {
	if err := f.enter(ctx, "ListAudit"); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	defer f.mu.Unlock()
	limit, ok := limitOf(flt.Limit, 100, store.MaxAuditPage)
	if !ok || flt.Before < 0 || len(flt.Action) > 64 {
		return nil, store.ErrInvalid
	}
	flt.Limit = limit
	var out []store.AuditEntry
	for i := len(f.audit) - 1; i >= 0; i-- {
		e := f.audit[i]
		if (flt.Before > 0 && e.ID >= flt.Before) || (flt.Action != "" && e.Action != flt.Action) {
			continue
		}
		out = append(out, e)
		if len(out) == flt.Limit {
			break
		}
	}
	return out, nil
}

// AuditEntries returns a copy of the whole audit log, oldest first (test
// helper, not part of store.Store).
func (f *Fake) AuditEntries() []store.AuditEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.audit)
}

// ---- Settings ----

func validSettingKey(k string) bool {
	if len(k) < 1 || len(k) > 128 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// GetSetting returns a setting.
func (f *Fake) GetSetting(ctx context.Context, key string) (string, bool, error) {
	if err := f.enter(ctx, "GetSetting"); err != nil {
		f.mu.Unlock()
		return "", false, err
	}
	defer f.mu.Unlock()
	if !validSettingKey(key) {
		return "", false, store.ErrInvalid
	}
	v, ok := f.settings[key]
	return v, ok, nil
}

// PutSetting stores a setting (value <= 64 KiB of valid UTF-8).
func (f *Fake) PutSetting(ctx context.Context, key, value string) error {
	if err := f.enter(ctx, "PutSetting"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	if !validSettingKey(key) || len(value) > 64<<10 || !utf8.ValidString(value) || strings.HasPrefix(key, "store.") {
		return store.ErrInvalid
	}
	f.settings[key] = value
	return nil
}

// Retention returns the retention settings.
func (f *Fake) Retention(ctx context.Context) (store.Retention, error) {
	if err := f.enter(ctx, "Retention"); err != nil {
		f.mu.Unlock()
		return store.Retention{}, err
	}
	defer f.mu.Unlock()
	return f.ret, nil
}

// SetRetention stores retention settings (non-negative values).
func (f *Fake) SetRetention(ctx context.Context, r store.Retention) error {
	if err := f.enter(ctx, "SetRetention"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	if r.EventDays < 0 || r.ResolvedDays < 0 || r.MaxBytes < 0 {
		return store.ErrInvalid
	}
	f.ret = r
	return nil
}

// SetRetentionAudited stores the retention settings, each of more and
// every audit row together: all or nothing (an injected failure changes
// nothing).
func (f *Fake) SetRetentionAudited(ctx context.Context, r store.Retention, e store.AuditEntry, more ...store.AuditedSetting) error {
	if err := f.enter(ctx, "SetRetentionAudited"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	if r.EventDays < 0 || r.ResolvedDays < 0 || r.MaxBytes < 0 {
		return store.ErrInvalid
	}
	rows := []store.AuditEntry{e}
	for _, m := range more {
		if !validSettingKey(m.Key) || len(m.Value) > 64<<10 || !utf8.ValidString(m.Value) || strings.HasPrefix(m.Key, "store.") {
			return store.ErrInvalid
		}
		rows = append(rows, m.Audit)
	}
	for _, a := range rows {
		if !validActor(a.Actor) || a.Action == "" || len(a.Action) > 64 || len(a.Addr) > 64 || len(a.Target) > 256 ||
			len(a.Detail) > 256 || !utf8.ValidString(a.Target) || !utf8.ValidString(a.Detail) || !utf8.ValidString(a.Action) {
			return store.ErrInvalid
		}
	}
	f.ret = r
	for _, m := range more {
		f.settings[m.Key] = m.Value
	}
	for _, a := range rows {
		a.ID = int64(len(f.audit)) + 1
		if a.At.IsZero() {
			a.At = f.Now()
		}
		f.audit = append(f.audit, a)
	}
	return nil
}

// PutSettingAudited stores one setting and its audit row together: both
// or neither (an injected failure changes nothing).
func (f *Fake) PutSettingAudited(ctx context.Context, m store.AuditedSetting) error {
	if err := f.enter(ctx, "PutSettingAudited"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	a := m.Audit
	if !validSettingKey(m.Key) || len(m.Value) > 64<<10 || !utf8.ValidString(m.Value) || strings.HasPrefix(m.Key, "store.") ||
		!validActor(a.Actor) || a.Action == "" || len(a.Action) > 64 || len(a.Addr) > 64 || len(a.Target) > 256 ||
		len(a.Detail) > 256 || !utf8.ValidString(a.Target) || !utf8.ValidString(a.Detail) || !utf8.ValidString(a.Action) {
		return store.ErrInvalid
	}
	f.settings[m.Key] = m.Value
	a.ID = int64(len(f.audit)) + 1
	if a.At.IsZero() {
		a.At = f.Now()
	}
	f.audit = append(f.audit, a)
	return nil
}

// ---- Maintenance ----

// ApplyRetention deletes old events not referenced by unresolved incidents
// and resolved incidents past ResolvedDays.
func (f *Fake) ApplyRetention(ctx context.Context, now time.Time) (store.RetentionResult, error) {
	if err := f.enter(ctx, "ApplyRetention"); err != nil {
		f.mu.Unlock()
		return store.RetentionResult{}, err
	}
	defer f.mu.Unlock()
	var res store.RetentionResult
	if f.ret.ResolvedDays > 0 {
		cut := now.Add(-time.Duration(f.ret.ResolvedDays) * 24 * time.Hour)
		for id, ir := range f.incs {
			if ir.inc.Status == store.StatusResolved && ir.resolved.Before(cut) {
				for _, k := range ir.keys {
					delete(f.findKeys, k)
				}
				delete(f.incs, id)
				f.statLog = slices.DeleteFunc(f.statLog, func(c store.StatusChangeEntry) bool { return c.IncidentID == id })
				res.IncidentsDeleted++
			}
		}
	}
	if f.ret.EventDays > 0 {
		keep := map[detect.EventRef]bool{}
		for _, ir := range f.incs {
			for r := range ir.evidence {
				keep[r] = true
			}
		}
		cut := now.Add(-time.Duration(f.ret.EventDays) * 24 * time.Hour)
		kept := f.events[:0]
		for _, r := range f.events {
			ref := detect.EventRef{Source: r.ev.Source, SourceEventID: r.ev.SourceEventID}
			if r.ev.Received.Before(cut) && !keep[ref] {
				delete(f.byKey, eventKey{r.ev.Source, r.ev.SourceEventID})
				f.pruned[eventKey{r.ev.Source, r.ev.SourceEventID}] = true
				res.EventsDeleted++
				continue
			}
			kept = append(kept, r)
		}
		clear(f.events[len(kept):])
		f.events = kept
	}
	res.BytesAfter = f.sizeLocked()
	return res, nil
}

// Backup writes a placeholder file at destPath (never overwriting).
func (f *Fake) Backup(ctx context.Context, destPath string) error {
	if err := f.enter(ctx, "Backup"); err != nil {
		f.mu.Unlock()
		return err
	}
	defer f.mu.Unlock()
	if destPath == "" {
		return store.ErrInvalid
	}
	fh, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return store.ErrInvalid
	}
	_, werr := fh.WriteString("storetest backup " + f.lineage + "\n")
	cerr := fh.Close()
	return errors.Join(werr, cerr)
}

// SizeBytes returns an estimate of the stored size.
func (f *Fake) SizeBytes(ctx context.Context) (int64, error) {
	if err := f.enter(ctx, "SizeBytes"); err != nil {
		f.mu.Unlock()
		return 0, err
	}
	defer f.mu.Unlock()
	return f.sizeLocked(), nil
}

func (f *Fake) sizeLocked() int64 {
	n := int64(4096)
	for _, r := range f.events {
		n += 256 + int64(len(r.ev.Raw))
	}
	return n + int64(len(f.audit))*128 + int64(len(f.incs))*512
}
