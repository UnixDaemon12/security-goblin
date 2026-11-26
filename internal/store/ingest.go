package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// eventCols is the explicit column list read for StoredEvent (never rowid aliases).
const eventCols = `id, source, source_event_id, kind, outcome, action, observed_s, observed_ns, received,
 host, app, subject, remote_addr, remote_port, local_addr, local_port, protocol, parser, parser_version,
 attrs, raw_sha256, raw`

// prefixed returns eventCols with every column qualified by alias.
func eventColsAs(alias string) string {
	return alias + `.id, ` + alias + `.source, ` + alias + `.source_event_id, ` + alias + `.kind, ` + alias + `.outcome, ` +
		alias + `.action, ` + alias + `.observed_s, ` + alias + `.observed_ns, ` + alias + `.received, ` + alias + `.host, ` +
		alias + `.app, ` + alias + `.subject, ` + alias + `.remote_addr, ` + alias + `.remote_port, ` + alias + `.local_addr, ` +
		alias + `.local_port, ` + alias + `.protocol, ` + alias + `.parser, ` + alias + `.parser_version, ` + alias + `.attrs, ` +
		alias + `.raw_sha256, ` + alias + `.raw`
}

// encodeAttrs renders attrs as a compact JSON array of [key, value] pairs.
func encodeAttrs(attrs []event.Attr) (string, error) {
	pairs := make([][2]string, len(attrs))
	for i, a := range attrs {
		pairs[i] = [2]string{a.Key, a.Value}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(pairs); err != nil {
		return "", err
	}
	out := bytes.TrimRight(buf.Bytes(), "\n")
	if len(out) > 8192 {
		return "", fmt.Errorf("%w: attributes too large", ErrInvalid)
	}
	return string(out), nil
}

func decodeAttrs(s string) ([]event.Attr, error) {
	if len(s) > 8192 {
		return nil, fmt.Errorf("%w: stored attributes oversize", ErrCorrupt)
	}
	var pairs [][2]string
	if err := json.Unmarshal([]byte(s), &pairs); err != nil || len(pairs) > event.MaxAttrs {
		return nil, fmt.Errorf("%w: stored attributes unreadable", ErrCorrupt)
	}
	if len(pairs) == 0 {
		return nil, nil
	}
	out := make([]event.Attr, len(pairs))
	for i, p := range pairs {
		out[i] = event.Attr{Key: p[0], Value: p[1]}
	}
	return out, nil
}

type scanner interface{ Scan(dest ...any) error }

func scanEvent(sc scanner) (StoredEvent, error) {
	var (
		se                 StoredEvent
		kind, rAddr, lAddr string
		obsS, obsNS        sql.NullInt64
		received           int64
		rPort, lPort, pv   int64
		outcome, action    int64
		attrs              string
		rawHash, raw       []byte
	)
	e := &se.Event
	if err := sc.Scan(&se.RowID, &e.Source, &e.SourceEventID, &kind, &outcome, &action, &obsS, &obsNS, &received,
		&e.Host, &e.App, &e.Subject, &rAddr, &rPort, &lAddr, &lPort, &e.Protocol, &e.Parser, &pv,
		&attrs, &rawHash, &raw); err != nil {
		return se, err
	}
	e.Kind = event.Kind(kind)
	e.Outcome = event.Outcome(outcome)
	e.Action = event.Action(action)
	if obsS.Valid {
		e.Observed = time.Unix(obsS.Int64, obsNS.Int64).UTC()
	}
	e.Received = time.Unix(0, received).UTC()
	var err error
	if rAddr != "" {
		if e.RemoteAddr, err = netip.ParseAddr(rAddr); err != nil {
			return se, fmt.Errorf("%w: stored address unreadable", ErrCorrupt)
		}
	}
	if lAddr != "" {
		if e.LocalAddr, err = netip.ParseAddr(lAddr); err != nil {
			return se, fmt.Errorf("%w: stored address unreadable", ErrCorrupt)
		}
	}
	e.RemotePort, e.LocalPort, e.ParserVersion = uint16(rPort), uint16(lPort), uint16(pv)
	if e.Attrs, err = decodeAttrs(attrs); err != nil {
		return se, err
	}
	if len(rawHash) != 32 {
		return se, fmt.Errorf("%w: stored hash", ErrCorrupt)
	}
	copy(e.RawSHA256[:], rawHash)
	if raw != nil {
		e.Raw = raw
	}
	return se, nil
}

func scanEvents(rows *sql.Rows, capHint int) ([]StoredEvent, error) {
	defer rows.Close()
	out := make([]StoredEvent, 0, min(capHint, 64))
	for rows.Next() {
		se, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, se)
	}
	if err := rows.Err(); err != nil {
		return nil, classify(err, "read events")
	}
	return out, nil
}

type preparedEvent struct {
	e     *event.Event
	hash  [32]byte
	attrs string
}

// ApplyBatch stores events, findings and counter deltas in one transaction.
//
// Every event and finding is validated first; any invalid item refuses the
// whole batch (ErrInvalid) before anything is written. An event whose
// (Source, SourceEventID) already exists is a Duplicate when its ContentHash
// matches and a Conflict otherwise; neither is written again. A finding whose
// evidence refers to an event that is neither in the batch nor stored refuses
// the batch (ErrInvalid), unless size-based retention deleted that event
// or another of its references is stored or remembered as deleted (see
// pruned.go): the finding is then recorded with the references that
// survive, and the others are counted in FindingRecord.PrunedEvidence
// and IncidentSummary.PrunedEvidence. A finding of a rule that opened
// IncidentRate incidents for its source in the last hour joins the
// source's flood incident instead of opening a new one (flood.go). A finding whose every evidence event is already
// evidence of an incident with the same RuleID and GroupKey is a re-report
// and is not recorded again. If the used database size (pages in use, see
// UsedBytes; the WAL file is not counted) would exceed Retention.MaxBytes the batch is refused with ErrFull
// and nothing is written. Two kinds of batch are exempt, so that what
// storage-full must not hide stays durable: a batch holding only counters
// (no quota check; one row per source), and a batch holding findings but no
// events, which may use the findings reserve above the cap (see
// FindingsReserve) so detections whose evidence is already stored and
// evidence-free findings such as source.silent still commit while events
// are refused. A failed commit returns ErrUncertain.
//
// A finding that raises the severity of a snoozed incident it joins ends
// the snooze in the same transaction (snoozed_until cleared, a status
// history row from and to the current status by "system" with reason
// SnoozeEndedReason, and an audit row "incident.unsnooze" by "system"), so
// the raise is announced; it is never silently passed over.
//
// Not guaranteed: the quota bounds the database's pages in use, not the
// disk: the WAL file is extra. It is reset after each checkpoint and
// truncated to journal_size_limit, but grows with every write while a read
// snapshot (a long query, a backup, the background integrity check) stops
// checkpoints from passing it. It is not counted because deletes add to it
// too: counting it let a held snapshot keep the store full with every event
// deleted (v6 RS-1).
func (s *SQLite) ApplyBatch(ctx context.Context, b Batch) (BatchResult, error) {
	var res BatchResult
	if len(b.Events) > MaxBatchEvents || len(b.Findings) > MaxBatchFindings || len(b.Counters) > MaxBatchCounters {
		return res, fmt.Errorf("%w: batch too large", ErrInvalid)
	}
	evs := make([]preparedEvent, len(b.Events))
	for i := range b.Events {
		e := &b.Events[i]
		if !validEvent(e) {
			return res, fmt.Errorf("%w: event %d", ErrInvalid, i)
		}
		a, err := encodeAttrs(e.Attrs)
		if err != nil {
			return res, fmt.Errorf("%w: event %d", ErrInvalid, i)
		}
		evs[i] = preparedEvent{e: e, hash: e.ContentHash(), attrs: a}
	}
	fs := make([]normFinding, len(b.Findings))
	for i := range b.Findings {
		n, ok := validFinding(&b.Findings[i])
		if !ok {
			return res, fmt.Errorf("%w: finding %d", ErrInvalid, i)
		}
		fs[i] = n
	}
	for i := range b.Counters {
		if !validCounter(&b.Counters[i]) {
			return res, fmt.Errorf("%w: counter %d", ErrInvalid, i)
		}
	}

	// minRecv is the batch's lowest receipt time, for size retention's
	// late-arrival check (commitMarks.noteBatch).
	minRecv := int64(math.MaxInt64)
	for i := range evs {
		minRecv = min(minRecv, evs[i].e.Received.UnixNano())
	}
	var maxID int64
	// relMin is the lowest receipt time of evidence released by the
	// per-incident budget in this batch: it stopped being evidence, so size
	// retention's protected-prefix skip must move back over it.
	relMin := int64(math.MaxInt64)
	// links is the net change of incident evidence links (linked minus
	// released), for the global evidence bound's estimate (space.go).
	var links int64
	// budgetRel is the evidence links the per-incident budget released
	// in this batch (MaintStatus.BudgetEvidenceReleased, after commit).
	var budgetRel int64
	// usedAfter is the used size the quota check read after an events
	// batch's inserts (0: not read), for the high-watermark backstop.
	var usedAfter int64
	err := s.writeThen(ctx, func(tx *sql.Tx) error {
		// The batch's statements are bounded (MaxBatchEvents events,
		// MaxBatchFindings findings) and run with a context that is never
		// cancelled: with a cancellable one the driver started a goroutine
		// per statement to watch it, and an ingest of many small findings
		// left hundreds of them waiting to be scheduled (v14: goroutine
		// spikes under the rotating attack). A cancelled ctx still rolls the
		// batch back: writeThen checks it before the commit.
		ctx := context.WithoutCancel(ctx)
		res, maxID, relMin, links, budgetRel, usedAfter = BatchResult{}, 0, math.MaxInt64, 0, 0, 0
		max := s.ret.Load().MaxBytes
		switch {
		case len(b.Events) == 0 && len(b.Findings) == 0:
			// Counter-only batches are exempt from the quota so drop and
			// refusal counts stay durable while storage is full. They
			// update one row per source (at most MaxBatchCounters), so
			// they cannot grow the database without bound.
			max = 0
		case len(b.Events) == 0 && max > 0:
			// Findings-only batches (at most MaxBatchFindings each) may
			// use the reserve above the cap, which bounds their total.
			max += FindingsReserve(max)
		}
		var usedBefore int64
		if max > 0 {
			used, err := s.usedBytes(ctx, tx)
			if err != nil {
				return err
			}
			if used >= max {
				return fmt.Errorf("%w: database at quota", ErrFull)
			}
			usedBefore = used
		}
		if err := s.insertEvents(ctx, tx, evs, &res, &maxID); err != nil {
			return err
		}
		if err := s.insertFindings(ctx, tx, fs, &res, &relMin, &links, &budgetRel); err != nil {
			return err
		}
		if err := addCounters(ctx, tx, b.Counters); err != nil {
			return err
		}
		if max > 0 {
			used, err := s.usedBytes(ctx, tx)
			if err != nil {
				return err
			}
			if used > max {
				// The used size may still be below the high watermark,
				// where a size-retention run has nothing to do: record
				// how much this batch needs, so the next run makes room
				// for it (see reclaimSpace) instead of finding nothing to
				// do while the writer retries the same batch.
				if len(b.Events) > 0 {
					s.noteSpaceNeed(used - usedBefore)
				}
				return fmt.Errorf("%w: batch would exceed quota", ErrFull)
			}
			if len(b.Events) > 0 {
				usedAfter = used
			}
		}
		return nil
	}, func() {
		if usedAfter > 0 {
			s.noteSpaceUsed(usedAfter)
		}
		if maxID > 0 {
			s.marks.noteBatch(s.now(), maxID, minRecv)
		}
		if relMin != math.MaxInt64 {
			s.marks.noteLate(relMin)
		}
		if links != 0 {
			s.evLinkDelta.Add(links)
		}
		if budgetRel > 0 {
			s.budgetReleased.Add(uint64(budgetRel))
		}
	})
	if err != nil {
		return BatchResult{}, err
	}
	return res, nil
}

// FindingsReserve is the space above Retention.MaxBytes that batches
// holding findings but no events may use: 2% of the cap, at least 1 MiB and
// at most 64 MiB. Events never use it. It is fixed (not a setting): it keeps
// detections and source.silent durable while storage is full, and its bound
// keeps the cap meaningful.
func FindingsReserve(maxBytes int64) int64 {
	if maxBytes <= 0 {
		return 0
	}
	return min(max(maxBytes/50, 1<<20), 64<<20)
}

// SnoozeEndedReason is the status-history reason recorded when a severity
// raise ends a snooze.
const SnoozeEndedReason = "snooze ended: severity raised"

// usedBytes is the quota measure: pages in use (excluding the freelist)
// times page size, as seen by tx. The WAL file is not counted (see
// ApplyBatch).
func (s *SQLite) usedBytes(ctx context.Context, tx *sql.Tx) (int64, error) {
	z, err := readSizes(ctx, tx)
	return z.used, err
}

// sizes is one reading of the database's size.
type sizes struct {
	used int64 // pages in use times page size: what the quota bounds
	file int64 // all pages (in use and free) times page size
}

func readSizes(ctx context.Context, tx *sql.Tx) (sizes, error) {
	var pages, free, size int64
	if err := tx.QueryRowContext(ctx, `SELECT p.page_count, f.freelist_count, s.page_size FROM pragma_page_count() p, pragma_freelist_count() f, pragma_page_size() s`).Scan(&pages, &free, &size); err != nil {
		return sizes{}, classify(err, "read size")
	}
	return sizes{used: (pages - free) * size, file: pages * size}, nil
}

// walBytes is the WAL file's size on disk (0 when absent).
func (s *SQLite) walBytes() int64 {
	if fi, err := os.Lstat(s.path + "-wal"); err == nil {
		return fi.Size()
	}
	return 0
}

// UsedBytes is the size Retention.MaxBytes bounds: the database's pages in
// use times the page size. Free pages (reused by new rows) and the WAL file
// are not counted; SizeBytes is the file size plus the WAL.
func (s *SQLite) UsedBytes(ctx context.Context) (int64, error) {
	return s.usedNow(ctx)
}

// insertChunk is the number of events per multi-row INSERT. One statement
// per chunk (instead of per event) shares the statement journal and the
// cursor setup across its rows; 128 x 23 parameters stays far below
// SQLite's bound-parameter limit.
const insertChunk = 128

const insertEventCols = `INSERT INTO events(source, source_event_id, content_hash, kind, outcome, action,
 observed_s, observed_ns, received, host, app, subject, remote_addr, remote_ip, remote_port, local_addr, local_port,
 protocol, parser, parser_version, attrs, raw_sha256, raw) VALUES`

const insertEventParams = 23

// insertEventsSQL inserts n events and returns the identity of each row
// actually inserted (an existing identity is skipped, not returned).
func insertEventsSQL(n int) string {
	var b strings.Builder
	b.Grow(len(insertEventCols) + n*48 + 96)
	b.WriteString(insertEventCols)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
	}
	b.WriteString(" ON CONFLICT(source, source_event_id) DO NOTHING RETURNING id, source, source_event_id")
	return b.String()
}

var insertChunkSQL = insertEventsSQL(insertChunk)

func appendEventArgs(args []any, p *preparedEvent) []any {
	e := p.e
	var obsS, obsNS any
	if !e.Observed.IsZero() {
		obsS, obsNS = e.Observed.Unix(), int64(e.Observed.Nanosecond())
	}
	var raw any
	if e.Raw != nil {
		raw = e.Raw
	}
	return append(args, e.Source, e.SourceEventID, p.hash[:], string(e.Kind), int64(e.Outcome), int64(e.Action),
		obsS, obsNS, e.Received.UnixNano(), e.Host, e.App, e.Subject, addrString(e.RemoteAddr), nullBlob(ipKey(e.RemoteAddr)),
		int64(e.RemotePort), addrString(e.LocalAddr), int64(e.LocalPort), e.Protocol, e.Parser, int64(e.ParserVersion),
		p.attrs, e.RawSHA256[:], raw)
}

type eventIdentity struct{ source, id string }

func (s *SQLite) insertEvents(ctx context.Context, tx *sql.Tx, evs []preparedEvent, res *BatchResult, maxID *int64) error {
	if len(evs) == 0 {
		return nil
	}
	look, err := tx.PrepareContext(ctx, `SELECT content_hash FROM events WHERE source=? AND source_event_id=?`)
	if err != nil {
		return classify(err, "prepare lookup")
	}
	defer look.Close()
	var full *sql.Stmt
	defer func() {
		if full != nil {
			full.Close()
		}
	}()
	var (
		ru       rollup
		args     = make([]any, 0, insertChunk*insertEventParams)
		first    = make(map[eventIdentity]int, insertChunk)
		inserted = make([]bool, insertChunk)
		newIDs   []int64
		newIdx   = make(map[int64]int, insertChunk)
	)
	for lo := 0; lo < len(evs); lo += insertChunk {
		chunk := evs[lo:min(lo+insertChunk, len(evs))]
		args = args[:0]
		clear(first)
		for i := range chunk {
			args = appendEventArgs(args, &chunk[i])
			k := eventIdentity{chunk[i].e.Source, chunk[i].e.SourceEventID}
			if _, ok := first[k]; !ok {
				first[k] = i
			}
		}
		var rows *sql.Rows
		if len(chunk) == insertChunk {
			if full == nil {
				if full, err = tx.PrepareContext(ctx, insertChunkSQL); err != nil {
					return classify(err, "prepare insert")
				}
			}
			rows, err = full.QueryContext(ctx, args...)
		} else {
			rows, err = tx.QueryContext(ctx, insertEventsSQL(len(chunk)), args...)
		}
		if err != nil {
			return classify(err, "insert event")
		}
		clear(inserted)
		clear(newIdx)
		newIDs = newIDs[:0]
		for rows.Next() {
			var id int64
			var k eventIdentity
			if err := rows.Scan(&id, &k.source, &k.id); err != nil {
				rows.Close()
				return classify(err, "insert event")
			}
			i, ok := first[k]
			if !ok || inserted[i] {
				rows.Close()
				return fmt.Errorf("%w: insert returned an unexpected row", ErrCorrupt)
			}
			inserted[i] = true
			*maxID = max(*maxID, id)
			newIDs = append(newIDs, id)
			newIdx[id] = i
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return classify(err, "insert event")
		}
		slices.Sort(newIDs)
		for _, id := range newIDs {
			e := chunk[newIdx[id]].e
			ru.add(id, e.Source, e.Received.UnixNano())
		}
		res.Inserted += len(newIDs)
		for i := range chunk {
			if inserted[i] {
				continue
			}
			p := &chunk[i]
			var h []byte
			if err := look.QueryRowContext(ctx, p.e.Source, p.e.SourceEventID).Scan(&h); err != nil {
				return classify(err, "lookup event")
			}
			if bytes.Equal(h, p.hash[:]) {
				res.Duplicates++
			} else {
				res.Conflicts++
			}
		}
	}
	return ru.write(ctx, tx)
}

func nullBlob(b []byte) any {
	if b == nil {
		return nil
	}
	return b
}

func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// incState is what insertFindings reads of the incident a finding joins.
type incState struct {
	id, lastSeen, sev, snoozed, events, addrs, seen, foldedGroups int64
	status                                                        string
}

const incStateCols = `id, last_seen, severity, snoozed_until, status, events, addrs, seen_n, folded_groups`

func scanIncState(r *sql.Row) (incState, error) {
	var st incState
	err := r.Scan(&st.id, &st.lastSeen, &st.sev, &st.snoozed, &st.status, &st.events, &st.addrs, &st.seen, &st.foldedGroups)
	return st, err
}

func (s *SQLite) insertFindings(ctx context.Context, tx *sql.Tx, fs []normFinding, res *BatchResult, relMin, links, budgetRel *int64) error {
	if len(fs) == 0 {
		return nil
	}
	now := s.now().UnixNano()
	evID, err := tx.PrepareContext(ctx, `SELECT id FROM events WHERE source=? AND source_event_id=?`)
	if err != nil {
		return classify(err, "prepare")
	}
	defer evID.Close()
	newSet := map[int64]bool{}
	updSet := map[int64]bool{}
	pol := s.evidencePolicy()
	rate := s.incidentRate()
	// overRate remembers (source, rule) pairs found over the incident
	// rate in this batch (the count only grows within a transaction);
	// budget holds each touched incident's events counter, for the
	// evidence budget applied once per incident after the batch's
	// findings (the same events are released as by a check per finding).
	overRate := map[[2]string]bool{}
	budget := map[int64]int64{}
	for i := range fs {
		n := &fs[i]
		f := n.f
		var dup int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM findings WHERE rule_id=? AND group_key=? AND evidence_hash=?`,
			f.RuleID, f.GroupKey, n.evidence[:]).Scan(&dup)
		if err == nil {
			continue // identical finding already recorded
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return classify(err, "lookup finding")
		}
		var key []byte
		if len(n.refs) > 0 {
			key = seenKey(f.RuleID, f.GroupKey, n.evidence)
			var seen bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM coalesced_seen WHERE key=?)`, key).Scan(&seen); err != nil {
				return classify(err, "lookup coalesced finding")
			}
			if seen {
				continue // replay of a coalesced finding (flood.go)
			}
		}
		ids := make([]int64, 0, len(n.refs))
		var pruned, unknown int64
		for _, r := range n.refs {
			var id int64
			if err := evID.QueryRowContext(ctx, r.Source, r.SourceEventID).Scan(&id); err != nil {
				if !errors.Is(err, sql.ErrNoRows) {
					return classify(err, "lookup evidence")
				}
				if s.pruned.has(refKeyOf(r.Source, r.SourceEventID)) {
					pruned++ // deleted by size-based retention: counted, not linked
				} else {
					unknown++
				}
				continue
			}
			ids = append(ids, id)
		}
		if unknown > 0 && len(ids) == 0 && pruned == 0 {
			// No reference is known to exist or to have existed: refused
			// (pruned.go). With one that is, the unknown ones were deleted
			// before their identities could be remembered.
			return fmt.Errorf("%w: finding %d references unknown evidence", ErrInvalid, i)
		}
		pruned += unknown
		if len(ids) > 0 {
			covered, err := evidenceCovered(ctx, tx, f.RuleID, f.GroupKey, ids)
			if err != nil {
				return err
			}
			if covered {
				continue // re-report of evidence already recorded for this rule and group
			}
		}
		st, err := scanIncState(tx.QueryRowContext(ctx, `SELECT `+incStateCols+` FROM incidents
 WHERE rule_id=? AND group_key=? AND status<>'resolved' AND flood=0 ORDER BY id DESC LIMIT 1`, f.RuleID, f.GroupKey))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return classify(err, "lookup incident")
		}
		joined := err == nil && n.at-st.lastSeen <= GroupWindow.Nanoseconds()
		folded := false
		if !joined && len(n.refs) > 0 {
			rk := [2]string{f.Source, f.RuleID}
			over := overRate[rk]
			if !over {
				if over, err = incidentsOverRate(ctx, tx, f.Source, f.RuleID, n.at, rate); err != nil {
					return err
				}
				overRate[rk] = over
			}
			if over {
				folded = true
				st, err = scanIncState(tx.QueryRowContext(ctx, `SELECT `+incStateCols+` FROM incidents
 WHERE rule_id=? AND group_key=? AND flood=1 AND source=? AND status<>'resolved' ORDER BY id DESC LIMIT 1`,
					f.RuleID, floodGroupKey(f.Source), f.Source))
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return classify(err, "lookup flood incident")
				}
				joined = err == nil && n.at-st.lastSeen <= GroupWindow.Nanoseconds()
			}
		}
		if joined {
			if !newSet[st.id] {
				updSet[st.id] = true
			}
			if int64(f.Severity) > st.sev && st.snoozed > now {
				if err := endSnooze(ctx, tx, st.id, st.status, now); err != nil {
					return err
				}
			}
		} else {
			title, group, subject, addr, flood := f.Title, f.GroupKey, f.Subject, f.RemoteAddr, 0
			if folded {
				title, group, subject, addr, flood = floodTitle(f.Title), floodGroupKey(f.Source), "", "", 1
			}
			r, err := tx.ExecContext(ctx, `INSERT INTO incidents(rule_id, group_key, title, status, severity, confidence, opened, last_seen,
 findings, events, source, subject, remote_addr, flood) VALUES(?,?,?,'open',?,?,?,?,0,0,?,?,?,?)`,
				f.RuleID, group, title, int64(f.Severity), int64(f.Confidence), n.at, n.at, f.Source, subject, addr, flood)
			if err != nil {
				return classify(err, "insert incident")
			}
			id, err := r.LastInsertId()
			if err != nil {
				return classify(err, "insert incident")
			}
			st = incState{id: id}
			newSet[id] = true
			res.NewIncidents = append(res.NewIncidents, id)
		}
		incID := st.id
		// Finding row or coalesced (evidence.go); a new remote address gets
		// a row up to MaxIncidentAddrs (flood.go).
		row, newAddr := true, false
		if joined && f.RemoteAddr != "" {
			var known bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE remote_addr=? AND incident_id=?)`, f.RemoteAddr, incID).Scan(&known); err != nil {
				return classify(err, "lookup finding address")
			}
			newAddr = !known
		}
		raised := joined && int64(f.Severity) > st.sev
		cappedAddr := joined && newAddr && st.addrs >= MaxIncidentAddrs
		if cappedAddr && !raised {
			row = false
		} else if joined && len(n.refs) > 0 && !raised && !(newAddr && st.addrs < MaxIncidentAddrs) {
			if row, err = findingRowDue(ctx, tx, incID, n.at, f.Subject, pol); err != nil {
				return err
			}
		}
		var addrInc, addrOver int64
		if f.RemoteAddr != "" && (!joined || newAddr) {
			if cappedAddr {
				addrOver = 1
			} else if row {
				addrInc = 1
			} else {
				addrOver = 1
			}
		}
		// Link the evidence to the incident, mark a finding row's first and
		// last evidence event as anchors, then keep the incident within
		// its evidence budget (evidence.go).
		var linked int64
		for _, id := range ids {
			r, err := tx.ExecContext(ctx, `INSERT INTO incident_events(incident_id, event_id) VALUES(?,?) ON CONFLICT DO NOTHING`, incID, id)
			if err != nil {
				return classify(err, "link incident")
			}
			k, err := r.RowsAffected()
			if err != nil {
				return classify(err, "link incident")
			}
			linked += k
		}
		if row && len(ids) > 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE incident_events SET anchor=1 WHERE incident_id=? AND event_id IN (?,?) AND anchor=0`,
				incID, ids[0], ids[len(ids)-1]); err != nil {
				return classify(err, "mark evidence anchors")
			}
		}
		budget[incID] = st.events + linked
		*links += linked
		var seenInc, groupInc, foldInc int64
		if row {
			rowAddr := f.RemoteAddr
			if cappedAddr {
				rowAddr = "" // keep a severity raise visible without retaining address 257
			}
			r, err := tx.ExecContext(ctx, `INSERT INTO findings(incident_id, rule_id, revision, severity, confidence, group_key, title, at,
 source, subject, remote_addr, count, evidence_hash, recorded, pruned_evidence) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				incID, f.RuleID, int64(f.Revision), int64(f.Severity), int64(f.Confidence), f.GroupKey, f.Title, n.at,
				f.Source, f.Subject, rowAddr, int64(f.Count), n.evidence[:], now, pruned)
			if err != nil {
				return classify(err, "insert finding")
			}
			fid, err := r.LastInsertId()
			if err != nil {
				return classify(err, "insert finding")
			}
			ord := 0
			for _, id := range ids {
				if _, err := tx.ExecContext(ctx, `INSERT INTO finding_events(finding_id, ord, event_id) VALUES(?,?,?)`, fid, ord, id); err != nil {
					return classify(err, "link finding")
				}
				ord++
			}
		} else {
			res.Coalesced++
			if key != nil {
				if seenInc, err = recordCoalesced(ctx, tx, incID, key, st.seen); err != nil {
					return err
				}
			}
		}
		if folded {
			foldInc = 1
			if st.foldedGroups < MaxFloodGroups {
				r, err := tx.ExecContext(ctx, `INSERT INTO flood_groups(incident_id, key) VALUES(?,?) ON CONFLICT DO NOTHING`,
					incID, hashKey([]byte(f.GroupKey)))
				if err != nil {
					return classify(err, "record folded group")
				}
				if groupInc, err = r.RowsAffected(); err != nil {
					return classify(err, "record folded group")
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE incidents SET severity=max(severity, ?), confidence=max(confidence, ?),
 last_seen=max(last_seen, ?), findings=findings+1, events=events+?, pruned_evidence=pruned_evidence+?,
 addrs=addrs+?, addr_overflow=addr_overflow+?, seen_n=seen_n+?, folded_groups=folded_groups+?, folded_findings=folded_findings+?,
 ack_new=ack_new+(status='acknowledged') WHERE id=?`,
			int64(f.Severity), int64(f.Confidence), n.at, linked, pruned, addrInc, addrOver, seenInc, groupInc, foldInc, incID); err != nil {
			return classify(err, "update incident")
		}
	}
	// Keep every touched incident within its evidence budget
	// (evidence.go); released links leave this batch's finding rows too.
	for _, id := range sortedKeys(budget) {
		released, rmin, err := enforceEvidenceBudget(ctx, tx, id, budget[id], pol)
		if err != nil {
			return err
		}
		*relMin = min(*relMin, rmin)
		*links -= int64(len(released))
		*budgetRel += int64(len(released))
	}
	res.Updated = append(res.Updated, sortedKeys(updSet)...)
	return nil
}

// recordCoalesced records a coalesced finding's key for incident incID
// (flood.go), dropping the incident's oldest coalescedTrim keys when it
// reaches MaxCoalescedSeen+coalescedTrim. It returns the change of the
// incident's seen_n.
func recordCoalesced(ctx context.Context, tx *sql.Tx, incID int64, key []byte, seen int64) (int64, error) {
	r, err := tx.ExecContext(ctx, `INSERT INTO coalesced_seen(incident_id, key) VALUES(?,?) ON CONFLICT(key) DO NOTHING`, incID, key)
	if err != nil {
		return 0, classify(err, "record coalesced finding")
	}
	k, err := r.RowsAffected()
	if err != nil || k == 0 {
		return 0, classify(err, "record coalesced finding")
	}
	if seen+1 < MaxCoalescedSeen+coalescedTrim {
		return 1, nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM coalesced_seen WHERE id IN (SELECT id FROM coalesced_seen WHERE incident_id=? ORDER BY id LIMIT ?)`,
		incID, coalescedTrim); err != nil {
		return 0, classify(err, "record coalesced finding")
	}
	return 1 - coalescedTrim, nil
}

// coalescedTrim is how many of an incident's oldest coalesced keys are
// dropped at once when it reaches MaxCoalescedSeen+coalescedTrim, so it
// holds between MaxCoalescedSeen and that.
const coalescedTrim = 256

// endSnooze ends an incident's snooze because a finding raised its
// severity: the snooze is cleared and the change is recorded in the status
// history and the audit log as the system, in the caller's transaction.
func endSnooze(ctx context.Context, tx *sql.Tx, incID int64, status string, now int64) error {
	if _, err := tx.ExecContext(ctx, `UPDATE incidents SET snoozed_until=0 WHERE id=?`, incID); err != nil {
		return classify(err, "end snooze")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO status_changes(incident_id, at, actor, from_status, to_status, reason) VALUES(?,?,?,?,?,?)`,
		incID, now, "system", status, status, SnoozeEndedReason); err != nil {
		return classify(err, "record snooze end")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(at, actor, addr, action, target, detail) VALUES(?,?,?,?,?,?)`,
		now, "system", "", "incident.unsnooze", "#"+strconv.FormatInt(incID, 10), "severity raised"); err != nil {
		return classify(err, "audit snooze end")
	}
	return nil
}

// findingRowDue reports whether a finding joining incident incID without
// raising its severity is recorded as its own row (see evidence.go): it
// comes FindingCooldown or more after the incident's newest finding row, or
// names a subject no finding of the incident named; and the incident holds
// fewer than MaxFindingRows rows. Otherwise it is coalesced.
//
// The common repeat (same subject as the newest row, inside the cooldown)
// costs one index seek. Otherwise the incident's rows are counted (at most
// MaxFindingRows index entries) and, for a subject that differs from the
// newest row's, searched for it (bounded the same way).
func findingRowDue(ctx context.Context, tx *sql.Tx, incID, at int64, subject string, p EvidencePolicy) (bool, error) {
	var lastAt int64
	var lastSubject string
	err := tx.QueryRowContext(ctx, `SELECT at, subject FROM findings WHERE incident_id=? ORDER BY id DESC LIMIT 1`, incID).Scan(&lastAt, &lastSubject)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, classify(err, "lookup last finding")
	}
	cooled := at-lastAt >= p.FindingCooldown.Nanoseconds()
	if !cooled && (subject == "" || subject == lastSubject) {
		return false, nil
	}
	var rows int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM findings WHERE incident_id=? LIMIT ?)`, incID, p.MaxFindingRows).Scan(&rows); err != nil {
		return false, classify(err, "count finding rows")
	}
	if rows >= int64(p.MaxFindingRows) {
		return false, nil
	}
	if cooled {
		return true, nil
	}
	var seen bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE incident_id=? AND subject=?)`, incID, subject).Scan(&seen); err != nil {
		return false, classify(err, "lookup finding subject")
	}
	return !seen, nil
}

// evidenceCovered reports whether every event in ids is already evidence of
// an incident of the same rule and group key. Such a finding adds nothing
// new: it is a re-report (for example a rate-limited Tick summary produced
// again after a restart cut the warm-up window inside an earlier summary),
// so it is treated like an identical finding and not recorded again. ids
// are distinct (one per de-duplicated reference).
func evidenceCovered(ctx context.Context, tx *sql.Tx, ruleID, groupKey string, ids []int64) (bool, error) {
	q := make([]byte, 0, 160+2*len(ids))
	q = append(q, `SELECT count(DISTINCT ie.event_id) FROM incident_events ie JOIN incidents i ON i.id=ie.incident_id
 WHERE i.rule_id=? AND i.group_key=? AND i.flood=0 AND ie.event_id IN (`...)
	args := make([]any, 0, 2+len(ids))
	args = append(args, ruleID, groupKey)
	for k, id := range ids {
		if k > 0 {
			q = append(q, ',')
		}
		q = append(q, '?')
		args = append(args, id)
	}
	q = append(q, ')')
	var n int64
	if err := tx.QueryRowContext(ctx, string(q), args...).Scan(&n); err != nil {
		return false, classify(err, "lookup evidence links")
	}
	return n == int64(len(ids)), nil
}

func sortedKeys[V any](m map[int64]V) []int64 {
	out := make([]int64, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func addCounters(ctx context.Context, tx *sql.Tx, cs []SourceCounter) error {
	for i := range cs {
		c := &cs[i]
		var cur [7]int64
		var last int64
		err := tx.QueryRowContext(ctx, `SELECT parsed, ignored, unsupported, malformed, oversize, dropped, refused, last_receipt
 FROM source_counters WHERE source=?`, c.Source).Scan(&cur[0], &cur[1], &cur[2], &cur[3], &cur[4], &cur[5], &cur[6], &last)
		exists := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return classify(err, "read counters")
		}
		d := [7]uint64{c.Parsed, c.Ignored, c.Unsupported, c.Malformed, c.Oversize, c.Dropped, c.Refused}
		for k := range cur {
			cur[k] = satAdd(cur[k], d[k])
		}
		if lr := optTime(c.LastReceipt); lr > last {
			last = lr
		}
		if exists {
			_, err = tx.ExecContext(ctx, `UPDATE source_counters SET parsed=?, ignored=?, unsupported=?, malformed=?, oversize=?,
 dropped=?, refused=?, last_receipt=? WHERE source=?`, cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], last, c.Source)
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO source_counters(source, parsed, ignored, unsupported, malformed, oversize,
 dropped, refused, last_receipt) VALUES(?,?,?,?,?,?,?,?,?)`, c.Source, cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], last)
		}
		if err != nil {
			return classify(err, "write counters")
		}
	}
	return nil
}

// RecentEvents returns events received at or after since, in receipt
// order (trusted Received, then row id), for engine warm-up. limit 0 means MaxRecentEvents; larger
// limits are refused. If more events exist the oldest are returned first and
// the caller should page with a later since.
func (s *SQLite) RecentEvents(ctx context.Context, since time.Time, limit int) ([]StoredEvent, error) {
	n, err := clampLimit(limit, MaxRecentEvents, MaxRecentEvents)
	if err != nil {
		return nil, err
	}
	var out []StoredEvent
	err = s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+eventCols+` FROM events WHERE received>=? ORDER BY received, id LIMIT ?`, clampNanos(since), n)
		if err != nil {
			return classify(err, "recent events")
		}
		out, err = scanEvents(rows, n)
		return err
	})
	return out, err
}

// clampNanos converts t to Unix nanoseconds, clamping to the trusted range
// so arbitrary filter times cannot overflow.
func clampNanos(t time.Time) int64 {
	switch {
	case t.IsZero() || t.Before(minTrusted):
		return minTrusted.UnixNano()
	case t.After(maxTrusted):
		return maxTrusted.UnixNano()
	}
	return t.UnixNano()
}

// MaxWarmupSeek bounds WarmupSince's n.
const MaxWarmupSeek = 10_000_000

// WarmupSince returns the receipt time from which the newest n events
// received at or after since begin: the trusted Received of the n-th newest
// such event, or since itself when there are n or fewer. A warm-up that
// replays RecentEvents from the returned time sees the newest events of the
// window instead of only its oldest. Events sharing the returned time may
// add a few beyond n. n outside 1..MaxWarmupSeek is ErrInvalid. It walks
// the received index only (no row reads).
func (s *SQLite) WarmupSince(ctx context.Context, since time.Time, n int) (time.Time, error) {
	if n < 1 || n > MaxWarmupSeek {
		return time.Time{}, fmt.Errorf("%w: limit", ErrInvalid)
	}
	lo := clampNanos(since)
	var at int64
	err := s.read(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT received FROM events WHERE received>=? ORDER BY received DESC LIMIT 1 OFFSET ?`, lo, n-1).Scan(&at)
		if errors.Is(err, sql.ErrNoRows) {
			at = lo
			return nil
		}
		return classify(err, "warm-up seek")
	})
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(0, at).UTC(), nil
}
