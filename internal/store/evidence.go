package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Per-incident evidence budget and finding coalescing (v7, Linux gate: a
// sustained brute force filled any size cap with protected evidence).
//
// Evidence of an incident is protected from size-based retention (the
// incident_events and finding_events links, see space.go). Without a bound,
// a pattern repeating for an hour (anyone who can reach UDP syslog can send
// one) linked hundreds of thousands of events to one incident, every one of
// them protected, until size retention found nothing left to delete and
// intake refused every source. Two bounds now apply in ApplyBatch, in the
// same transaction as the finding:
//
//   - Evidence budget: an incident keeps protection for its first KeepFirst
//     and its newest KeepLast evidence events (by event row id, which is
//     commit order), plus the anchors of its finding rows: the first and
//     last evidence event of every recorded finding row (v9 ER-3; finding
//     rows are bounded by MaxFindingRows, MaxIncidentAddrs and the
//     severity levels, so anchors are bounded too). When a finding links
//     more, the other events in between are released: their
//     incident_events link and the links of this incident's findings to
//     them are removed, and they are counted in the incident's
//     ReleasedEvidence and in each finding row's ReleasedEvidence (a
//     mutable counter: finding rows are immutable). A released event is
//     not deleted; it stays searchable and becomes an ordinary candidate
//     for size-based retention (unless another incident still protects
//     it). IncidentSummary.Events keeps counting every evidence event ever
//     linked, so the incident shows the true total.
//   - Finding coalescing: a finding that joins an open incident is
//     recorded as its own finding row only when it raises the incident's
//     severity, has no evidence (source.silent episodes), comes from a
//     remote address no finding row of the incident has (up to
//     MaxIncidentAddrs, flood.go), names a subject no finding of the
//     incident named, or comes FindingCooldown or more after the
//     incident's newest finding row; an incident holds at most
//     MaxFindingRows rows, beyond which only severity raises, new
//     addresses and evidence-free findings add rows. Every other finding
//     is coalesced: it updates the incident (findings, events, severity,
//     confidence, last seen) and links its evidence within the budget, but
//     writes no finding row and no finding_events rows; its evidence hash
//     is recorded so a replay is recognised (flood.go). The attack stays
//     visible: the incident's counters keep rising and its newest evidence
//     keeps moving.
//
//   - Global bound (v8, v9): the budget above is per incident, so many
//     incidents (an attacker rotating addresses or account names opens one
//     each) could still fill the cap with protected evidence. When the
//     incident evidence links, estimated at the bytes per event size
//     retention measures, exceed EvidenceSharePct of Retention.MaxBytes, a
//     size-retention run releases evidence down to globalTargetPct of that
//     share, in bounded batches, in three phases, each only while still
//     over: (1) the incidents holding the most are trimmed to one common
//     level, never below GlobalEvidenceFloor (16 first + 16 newest),
//     largest and then oldest first, anchors kept; (2) whole incidents,
//     lowest severity first, then oldest (the newest open high and
//     critical incidents last), down to their first and newest event and
//     their anchors; (3) in the same order, every link, anchors included:
//     the incident and its finding rows remain with their counts and
//     released counters. Protected evidence therefore cannot fill the cap;
//     with the incident flood fold (flood.go) bounding new incidents per
//     source, incident and finding rows cannot either at the attack rates
//     one source can drive. Released events count in ReleasedEvidence
//     exactly as budget releases do.
//
// Not guaranteed: an event released from the budget and cited again later
// (rules cite the first and the most recent events, so this is rare) is
// linked and counted again. Coalesced findings are not in the change feed
// (no finding row), so the notifier announces the incident, every severity
// raise and each cooldown period's finding, not every repeat. Phase 3 can
// leave an incident with no evidence in its list; its counts say how many
// events it had. Incidents recorded before schema version 5 keep released
// events in PrunedEvidence (one counter then).

// EvidencePolicy bounds protected evidence and finding rows per incident.
type EvidencePolicy struct {
	KeepFirst       int           // oldest evidence events kept protected per incident
	KeepLast        int           // newest evidence events kept protected per incident
	FindingCooldown time.Duration // a repeat within this of the newest finding row is coalesced
	MaxFindingRows  int           // finding rows per incident beyond which repeats always coalesce
}

// Evidence policy bounds and default. The bounds are safety guarantees:
// every value they allow keeps protected evidence per incident bounded.
const (
	MinEvidenceKeep    = 16 // detect.MaxEvidence: one finding's references fit
	MaxEvidenceKeep    = 65536
	MinFindingCooldown = time.Minute
	MaxFindingCooldown = 24 * time.Hour
	MinFindingRows     = 16
	MaxFindingRows     = 100000
)

// DefaultEvidencePolicy applies until SetEvidencePolicyAudited is called.
var DefaultEvidencePolicy = EvidencePolicy{KeepFirst: 256, KeepLast: 256, FindingCooldown: 10 * time.Minute, MaxFindingRows: MaxIncidentFindings}

const settingEvidencePolicy = reservedSettingPrefix + "evidence_policy"

// Global evidence share bounds and default (see EvidenceSharePct). The
// floor kept per incident is fixed: 16 first + 16 newest events (one
// finding's references each).
const (
	DefaultEvidenceSharePct = 50
	MinEvidenceSharePct     = 10
	MaxEvidenceSharePct     = 90
	GlobalEvidenceFloor     = 2 * MinEvidenceKeep
)

const settingEvidenceShare = reservedSettingPrefix + "evidence_share"

// EvidenceSharePct returns the share of Retention.MaxBytes (percent) that
// incident evidence may take before size retention releases middle
// evidence across incidents (see the package comment above
// EvidencePolicy). Default DefaultEvidenceSharePct; a stored value that does
// not validate reads as the default.
func (s *SQLite) EvidenceSharePct(context.Context) (int, error) {
	if s.closed.Load() {
		return 0, ErrClosed
	}
	return s.evidenceShare(), nil
}

func (s *SQLite) evidenceShare() int {
	if v := int(s.evShare.Load()); v >= MinEvidenceSharePct && v <= MaxEvidenceSharePct {
		return v
	}
	return DefaultEvidenceSharePct
}

// SetEvidenceSharePctAudited sets EvidenceSharePct
// (MinEvidenceSharePct..MaxEvidenceSharePct) and appends the audit row e
// in the same transaction: if either fails, nothing changes.
func (s *SQLite) SetEvidenceSharePctAudited(ctx context.Context, pct int, e AuditEntry) error {
	if pct < MinEvidenceSharePct || pct > MaxEvidenceSharePct {
		return fmt.Errorf("%w: evidence share", ErrInvalid)
	}
	return s.setSettingAudited(ctx, settingEvidenceShare, strconv.Itoa(pct), "set evidence share", e,
		func() { s.evShare.Store(int32(pct)) })
}

// setEvidenceSharePct sets EvidenceSharePct without an audit row (tests).
func (s *SQLite) setEvidenceSharePct(ctx context.Context, pct int) error {
	if pct < MinEvidenceSharePct || pct > MaxEvidenceSharePct {
		return fmt.Errorf("%w: evidence share", ErrInvalid)
	}
	return s.writeThen(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`, settingEvidenceShare, strconv.Itoa(pct), s.now().UnixNano())
		return classify(err, "set evidence share")
	}, func() { s.evShare.Store(int32(pct)) })
}

func validEvidencePolicy(p EvidencePolicy) bool {
	return p.KeepFirst >= MinEvidenceKeep && p.KeepFirst <= MaxEvidenceKeep &&
		p.KeepLast >= MinEvidenceKeep && p.KeepLast <= MaxEvidenceKeep &&
		p.FindingCooldown >= MinFindingCooldown && p.FindingCooldown <= MaxFindingCooldown &&
		p.FindingCooldown%time.Second == 0 &&
		p.MaxFindingRows >= MinFindingRows && p.MaxFindingRows <= MaxFindingRows
}

func (p EvidencePolicy) encode() string {
	return strconv.Itoa(p.KeepFirst) + " " + strconv.Itoa(p.KeepLast) + " " +
		strconv.FormatInt(int64(p.FindingCooldown/time.Second), 10) + " " + strconv.Itoa(p.MaxFindingRows)
}

func decodeEvidencePolicy(v string) (EvidencePolicy, bool) {
	f := strings.Fields(v)
	if len(f) != 4 {
		return EvidencePolicy{}, false
	}
	var n [4]int
	for i := range f {
		x, err := strconv.Atoi(f[i])
		if err != nil || x < 0 || x > 1<<30 {
			return EvidencePolicy{}, false
		}
		n[i] = x
	}
	p := EvidencePolicy{KeepFirst: n[0], KeepLast: n[1], FindingCooldown: time.Duration(n[2]) * time.Second, MaxFindingRows: n[3]}
	return p, validEvidencePolicy(p)
}

// EvidencePolicy returns the policy in force. A stored value that does not
// validate (it can only get there by editing the file) is reported as
// DefaultEvidencePolicy, which is then in force.
func (s *SQLite) EvidencePolicy(context.Context) (EvidencePolicy, error) {
	if s.closed.Load() {
		return EvidencePolicy{}, ErrClosed
	}
	return s.evidencePolicy(), nil
}

func (s *SQLite) evidencePolicy() EvidencePolicy {
	if p := s.evp.Load(); p != nil {
		return *p
	}
	return DefaultEvidencePolicy
}

// loadEvidencePolicy reads the stored policy (Open).
func (s *SQLite) loadEvidencePolicy(ctx context.Context) error {
	var v string
	err := s.w.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, settingEvidencePolicy).Scan(&v)
	p := DefaultEvidencePolicy
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return classify(err, "read evidence policy")
	default:
		if d, ok := decodeEvidencePolicy(v); ok {
			p = d
		}
	}
	s.evp.Store(&p)
	err = s.w.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, settingEvidenceShare).Scan(&v)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return classify(err, "read evidence share")
	default:
		if n, err := strconv.Atoi(v); err == nil && n >= MinEvidenceSharePct && n <= MaxEvidenceSharePct {
			s.evShare.Store(int32(n))
		}
	}
	return s.loadIncidentRate(ctx)
}

// SetEvidencePolicyAudited replaces the evidence policy (see
// EvidencePolicy for bounds) and appends the audit row e in the same
// transaction: if either fails, nothing changes. It applies to findings
// committed afterwards; incidents already holding more protected evidence
// than a smaller budget allows are trimmed by their next finding.
func (s *SQLite) SetEvidencePolicyAudited(ctx context.Context, p EvidencePolicy, e AuditEntry) error {
	if !validEvidencePolicy(p) {
		return fmt.Errorf("%w: evidence policy", ErrInvalid)
	}
	return s.setSettingAudited(ctx, settingEvidencePolicy, p.encode(), "set evidence policy", e,
		func() { s.evp.Store(&p) })
}

// setEvidencePolicy replaces the evidence policy without an audit row
// (tests).
func (s *SQLite) setEvidencePolicy(ctx context.Context, p EvidencePolicy) error {
	if !validEvidencePolicy(p) {
		return fmt.Errorf("%w: evidence policy", ErrInvalid)
	}
	return s.writeThen(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`, settingEvidencePolicy, p.encode(), s.now().UnixNano())
		return classify(err, "set evidence policy")
	}, func() { s.evp.Store(&p) })
}

// enforceEvidenceBudget releases the evidence of incident incID beyond its
// first keepFirst and newest keepLast events (by event row id), sparing
// anchors (the first and last evidence event of each recorded finding row,
// incident_events.anchor), which are kept on top of the budget. It returns
// the released event ids and the lowest receipt time among them
// (math.MaxInt64 when none). total is the incident's events counter after
// this finding's links: when it is within the budget no link can be over
// it, and nothing is read.
func enforceEvidenceBudget(ctx context.Context, tx *sql.Tx, incID, total int64, p EvidencePolicy) (map[int64]bool, int64, error) {
	budget := int64(p.KeepFirst + p.KeepLast)
	if total <= budget {
		return nil, math.MaxInt64, nil
	}
	var n int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM incident_events WHERE incident_id=? AND anchor=0`, incID).Scan(&n); err != nil {
		return nil, 0, classify(err, "count evidence")
	}
	excess := n - budget
	if excess <= 0 {
		return nil, math.MaxInt64, nil
	}
	ids, minR, err := selectRelease(ctx, tx, `SELECT ie.event_id, e.received FROM incident_events ie JOIN events e ON e.id=ie.event_id
 WHERE ie.incident_id=? AND ie.anchor=0 ORDER BY ie.event_id LIMIT ? OFFSET ?`, incID, excess, p.KeepFirst)
	if err != nil {
		return nil, 0, err
	}
	if err := releaseLinks(ctx, tx, incID, ids); err != nil {
		return nil, 0, err
	}
	released := make(map[int64]bool, len(ids))
	for _, id := range ids {
		released[id] = true
	}
	return released, minR, nil
}

// selectRelease runs a query returning (event id, receipt time) rows and
// returns the ids and the lowest receipt time (math.MaxInt64 when none).
func selectRelease(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]int64, int64, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, classify(err, "select released evidence")
	}
	defer rows.Close()
	var ids []int64
	minR := int64(math.MaxInt64)
	for rows.Next() {
		var id, r int64
		if err := rows.Scan(&id, &r); err != nil {
			return nil, 0, classify(err, "select released evidence")
		}
		ids = append(ids, id)
		minR = min(minR, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, classify(err, "select released evidence")
	}
	return ids, minR, nil
}

// releaseChunk bounds the ids per statement in releaseLinks.
const releaseChunk = 1024

// releaseLinks releases incident incID's evidence links to the events in
// ids (released from protection, not deleted): the links to the incident
// and from its findings are removed, the released count of every finding
// row that lost a link (finding_released) and the incident's
// released_evidence are raised.
func releaseLinks(ctx context.Context, tx *sql.Tx, incID int64, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	perFinding := map[int64]int64{}
	args := make([]any, 0, min(len(ids), releaseChunk)+1)
	for lo := 0; lo < len(ids); lo += releaseChunk {
		part := ids[lo:min(lo+releaseChunk, len(ids))]
		args = append(args[:0], incID)
		for _, id := range part {
			args = append(args, id)
		}
		in := strings.Repeat(",?", len(part))[1:]
		if _, err := tx.ExecContext(ctx, `DELETE FROM incident_events WHERE incident_id=? AND event_id IN (`+in+`)`, args...); err != nil {
			return classify(err, "release evidence")
		}
		rows, err := tx.QueryContext(ctx, `DELETE FROM finding_events WHERE finding_id IN (SELECT id FROM findings WHERE incident_id=?)
 AND event_id IN (`+in+`) RETURNING finding_id`, args...)
		if err != nil {
			return classify(err, "release evidence")
		}
		for rows.Next() {
			var fid int64
			if err := rows.Scan(&fid); err != nil {
				rows.Close()
				return classify(err, "release evidence")
			}
			perFinding[fid]++
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return classify(err, "release evidence")
		}
	}
	for _, fid := range sortedKeys(perFinding) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO finding_released(finding_id, n) VALUES(?,?)
 ON CONFLICT(finding_id) DO UPDATE SET n=n+excluded.n`, fid, perFinding[fid]); err != nil {
			return classify(err, "release evidence")
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE incidents SET released_evidence=released_evidence+? WHERE id=?`, len(ids), incID); err != nil {
		return classify(err, "release evidence")
	}
	return nil
}

// Global evidence bound work limits: links released per write
// transaction, per size-retention run, incidents above the floor tracked
// per run (the largest are kept when there are more), and incidents
// examined per run by the whole-incident phases.
const (
	globalReleaseBatch = 4096
	globalReleaseMax   = 64 * globalReleaseBatch
	globalTrackedMax   = 1 << 18
	globalScanMax      = 1 << 17
	globalScanBatch    = 512
)

// incLinks is one incident's evidence link count.
type incLinks struct{ id, n int64 }

// evidenceLinks counts incident evidence links in one ordered walk of the
// incident_events primary key: the total, and the incidents holding more
// than GlobalEvidenceFloor (at most globalTrackedMax, the largest; ties
// keep the oldest).
func evidenceLinks(ctx context.Context, tx *sql.Tx) (int64, []incLinks, error) {
	rows, err := tx.QueryContext(ctx, `SELECT incident_id, count(*) FROM incident_events GROUP BY incident_id`)
	if err != nil {
		return 0, nil, classify(err, "count evidence links")
	}
	defer rows.Close()
	var total int64
	var over []incLinks
	for rows.Next() {
		var c incLinks
		if err := rows.Scan(&c.id, &c.n); err != nil {
			return 0, nil, classify(err, "count evidence links")
		}
		total += c.n
		if c.n <= GlobalEvidenceFloor {
			continue
		}
		over = append(over, c)
		if len(over) >= 2*globalTrackedMax {
			over = largestLinks(over, globalTrackedMax)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, nil, classify(err, "count evidence links")
	}
	return total, largestLinks(over, globalTrackedMax), nil
}

// largestLinks sorts incidents by link count descending, then id ascending
// (oldest first), and keeps the first n.
func largestLinks(l []incLinks, n int) []incLinks {
	slices.SortFunc(l, func(a, b incLinks) int {
		if a.n != b.n {
			return cmp.Compare(b.n, a.n)
		}
		return cmp.Compare(a.id, b.id)
	})
	if len(l) > n {
		l = l[:n]
	}
	return l
}

// globalKeepLevel returns the per-incident link count every incident is
// trimmed to so the total fits target: the highest level K (at least
// GlobalEvidenceFloor) with sum(min(n, K)) <= target, where below is the
// links of incidents at or under the floor (never released) and over is
// sorted by count descending.
func globalKeepLevel(over []incLinks, below, target int64) int64 {
	if len(over) == 0 {
		return math.MaxInt64
	}
	// Ascending walk: with the k smallest incidents above the floor kept
	// whole, the rest share what is left equally.
	rest := target - below
	for i := len(over) - 1; i >= 0; i-- {
		left := int64(i + 1) // incidents not yet kept whole
		k := rest / left
		if k < over[i].n {
			return max(k, GlobalEvidenceFloor)
		}
		rest -= over[i].n
	}
	return math.MaxInt64 // everything fits
}

// releaseMiddle releases up to limit evidence links of incident incID
// beyond its first keep/2 and newest keep-keep/2 non-anchor events (by
// event row id); anchors are kept. The links released are selected by
// that keep window in one statement of the caller's write transaction:
// the window's two bounds are read from incident_events as it is in that
// transaction, never derived from a count read earlier (v10 P8-2: an
// incident the per-incident budget shrank after the run counted it must
// still keep its newest events). It returns how many it released and the
// lowest receipt time among them.
func releaseMiddle(ctx context.Context, tx *sql.Tx, incID, keep, limit int64) (int64, int64, error) {
	first, last := keep/2, keep-keep/2
	if first < 1 || last < 1 || limit <= 0 {
		return 0, math.MaxInt64, nil
	}
	// With fewer than keep non-anchor links one bound is NULL and nothing
	// is selected; the bounds never overlap the kept ends.
	ids, minR, err := selectRelease(ctx, tx, `SELECT ie.event_id, e.received FROM incident_events ie JOIN events e ON e.id=ie.event_id
 WHERE ie.incident_id=? AND ie.anchor=0
 AND ie.event_id>(SELECT event_id FROM incident_events WHERE incident_id=? AND anchor=0 ORDER BY event_id LIMIT 1 OFFSET ?)
 AND ie.event_id<(SELECT event_id FROM incident_events WHERE incident_id=? AND anchor=0 ORDER BY event_id DESC LIMIT 1 OFFSET ?)
 ORDER BY ie.event_id LIMIT ?`, incID, incID, first-1, incID, last-1, limit)
	if err != nil {
		return 0, 0, err
	}
	if err := releaseLinks(ctx, tx, incID, ids); err != nil {
		return 0, 0, err
	}
	return int64(len(ids)), minR, nil
}

// releaseWhole releases up to limit evidence links of incident incID for
// the whole-incident phases of the global bound: with ends, every
// non-anchor link except the incident's first and newest evidence event
// (anchors are kept); without, every link, anchors included (the incident
// and its finding rows remain, with their counts). It returns how many it
// released and the lowest receipt time among them.
func releaseWhole(ctx context.Context, tx *sql.Tx, incID int64, ends bool, limit int64) (int64, int64, error) {
	q := `SELECT ie.event_id, e.received FROM incident_events ie JOIN events e ON e.id=ie.event_id
 WHERE ie.incident_id=? ORDER BY ie.event_id LIMIT ?`
	args := []any{incID, limit}
	if ends {
		q = `SELECT ie.event_id, e.received FROM incident_events ie JOIN events e ON e.id=ie.event_id
 WHERE ie.incident_id=? AND ie.anchor=0
 AND ie.event_id>(SELECT min(event_id) FROM incident_events WHERE incident_id=?)
 AND ie.event_id<(SELECT max(event_id) FROM incident_events WHERE incident_id=?)
 ORDER BY ie.event_id LIMIT ?`
		args = []any{incID, incID, incID, limit}
	}
	ids, minR, err := selectRelease(ctx, tx, q, args...)
	if err != nil {
		return 0, 0, err
	}
	if err := releaseLinks(ctx, tx, incID, ids); err != nil {
		return 0, 0, err
	}
	return int64(len(ids)), minR, nil
}
