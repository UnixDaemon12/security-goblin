package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

const incidentCols = `id, rule_id, title, severity, confidence, status, opened, last_seen, findings, events,
 source, subject, remote_addr, snoozed_until, group_key, pruned_evidence, released_evidence, flood,
 folded_groups, folded_findings, addr_overflow, ack_new`

func scanIncident(sc scanner) (IncidentSummary, error) {
	var (
		is                    IncidentSummary
		sev, conf             int64
		status                string
		opened, last, snoozed int64
		findings, events      int64
		pruned, released      int64
		flood                 int64
		fGroups, fFindings    int64
		addrOver, ackNew      int64
	)
	if err := sc.Scan(&is.ID, &is.RuleID, &is.Title, &sev, &conf, &status, &opened, &last, &findings, &events,
		&is.Source, &is.Subject, &is.RemoteAddr, &snoozed, &is.GroupKey, &pruned, &released, &flood,
		&fGroups, &fFindings, &addrOver, &ackNew); err != nil {
		return is, err
	}
	is.Severity, is.Confidence, is.Status = detect.Severity(sev), detect.Confidence(conf), Status(status)
	is.Opened, is.LastSeen, is.SnoozedUntil = fromNanos(opened), fromNanos(last), fromNanos(snoozed)
	is.Findings, is.Events, is.PrunedEvidence, is.ReleasedEvidence = int(findings), int(events), int(pruned), int(released)
	is.Flood, is.FoldedGroups, is.FoldedFindings, is.AddrOverflow = flood == 1, int(fGroups), int(fFindings), int(addrOver)
	is.NewSinceAck = int(ackNew)
	return is, nil
}

// ListIncidents returns incident summaries newest first (by id) with keyset
// pagination on Before. Limit 0 means 50; 1..MaxIncidentPage is accepted.
// Query is a case-insensitive (ASCII) substring match on title, subject and
// remote address; it is not indexed, so it scans incidents in id order until
// the page is full. A Query that is an IP address also matches incidents
// with a finding row from that address (indexed; see flood.go).
func (s *SQLite) ListIncidents(ctx context.Context, f IncidentFilter) ([]IncidentSummary, error) {
	limit, err := clampLimit(f.Limit, 50, MaxIncidentPage)
	if err != nil {
		return nil, err
	}
	var (
		where []string
		args  []any
	)
	if len(f.Status) > 0 {
		if len(f.Status) > 3 {
			return nil, fmt.Errorf("%w: status filter", ErrInvalid)
		}
		ph := make([]string, len(f.Status))
		for i, st := range f.Status {
			if !validStatus(st) {
				return nil, fmt.Errorf("%w: status filter", ErrInvalid)
			}
			ph[i] = "?"
			args = append(args, string(st))
		}
		where = append(where, "status IN ("+strings.Join(ph, ",")+")")
	}
	if f.MinSev != 0 {
		if f.MinSev > detect.SevCritical {
			return nil, fmt.Errorf("%w: severity filter", ErrInvalid)
		}
		where = append(where, "severity>=?")
		args = append(args, int64(f.MinSev))
	}
	if f.Source != "" {
		if !event.ValidID(f.Source) {
			return nil, fmt.Errorf("%w: source filter", ErrInvalid)
		}
		where = append(where, "source=?")
		args = append(args, f.Source)
	}
	if f.RuleID != "" {
		if !event.ValidID(f.RuleID) {
			return nil, fmt.Errorf("%w: rule filter", ErrInvalid)
		}
		where = append(where, "rule_id=?")
		args = append(args, f.RuleID)
	}
	if f.GroupKey != "" {
		if !plainText(f.GroupKey, 1, maxGroupKey) {
			return nil, fmt.Errorf("%w: group filter", ErrInvalid)
		}
		where = append(where, "group_key=?")
		args = append(args, f.GroupKey)
	}
	if f.Query != "" {
		if !plainText(f.Query, 1, maxQuery) {
			return nil, fmt.Errorf("%w: query filter", ErrInvalid)
		}
		cond := "instr(lower(title), lower(?))>0 OR instr(lower(subject), lower(?))>0 OR instr(lower(remote_addr), lower(?))>0"
		args = append(args, f.Query, f.Query, f.Query)
		if a, err := netip.ParseAddr(f.Query); err == nil {
			cond += " OR id IN (SELECT incident_id FROM findings WHERE remote_addr=?)"
			args = append(args, a.String())
		}
		where = append(where, "("+cond+")")
	}
	if f.Before < 0 {
		return nil, fmt.Errorf("%w: cursor", ErrInvalid)
	}
	if f.Before > 0 {
		where = append(where, "id<?")
		args = append(args, f.Before)
	}
	if !f.IncludeSnoozed {
		where = append(where, "snoozed_until<=?")
		args = append(args, s.now().UnixNano())
	}
	q := `SELECT ` + incidentCols + ` FROM incidents`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	var out []IncidentSummary
	err = s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return classify(err, "list incidents")
		}
		defer rows.Close()
		for rows.Next() {
			is, err := scanIncident(rows)
			if err != nil {
				return classify(err, "list incidents")
			}
			out = append(out, is)
		}
		return classify(rows.Err(), "list incidents")
	})
	return out, err
}

// GetIncident returns one incident with its newest MaxIncidentFindings
// findings, notes and status changes (each newest first), read in one
// snapshot.
func (s *SQLite) GetIncident(ctx context.Context, id int64) (Incident, error) {
	var inc Incident
	if id <= 0 {
		return inc, ErrNotFound
	}
	err := s.read(ctx, func(tx *sql.Tx) error {
		is, err := scanIncident(tx.QueryRowContext(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id=?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return classify(err, "get incident")
		}
		inc.IncidentSummary = is
		if inc.FindingsList, err = readFindings(ctx, tx, id); err != nil {
			return err
		}
		if inc.Notes, err = readNotes(ctx, tx, id); err != nil {
			return err
		}
		inc.History, err = readHistory(ctx, tx, id)
		return err
	})
	return inc, err
}

func readFindings(ctx context.Context, tx *sql.Tx, incID int64) ([]FindingRecord, error) {
	rows, err := tx.QueryContext(ctx, `SELECT f.id, f.rule_id, f.revision, f.severity, f.confidence, f.group_key, f.title, f.at, f.source, f.subject,
 f.remote_addr, f.count, f.recorded, f.pruned_evidence, coalesce(r.n, 0) FROM findings f LEFT JOIN finding_released r ON r.finding_id=f.id
 WHERE f.incident_id=? ORDER BY f.id DESC LIMIT ?`, incID, MaxIncidentFindings)
	if err != nil {
		return nil, classify(err, "read findings")
	}
	var out []FindingRecord
	idx := map[int64]int{}
	for rows.Next() {
		var (
			fr                  FindingRecord
			rev, sev, conf, cnt int64
			at, recorded        int64
			pruned, released    int64
		)
		f := &fr.Finding
		if err := rows.Scan(&fr.ID, &f.RuleID, &rev, &sev, &conf, &f.GroupKey, &f.Title, &at, &f.Source, &f.Subject,
			&f.RemoteAddr, &cnt, &recorded, &pruned, &released); err != nil {
			rows.Close()
			return nil, classify(err, "read findings")
		}
		f.Revision, f.Severity, f.Confidence, f.Count = uint16(rev), detect.Severity(sev), detect.Confidence(conf), int(cnt)
		f.At, fr.Recorded, fr.PrunedEvidence, fr.ReleasedEvidence = fromNanos(at), fromNanos(recorded), int(pruned), int(released)
		idx[fr.ID] = len(out)
		out = append(out, fr)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, classify(err, "read findings")
	}
	rows.Close()
	if len(out) == 0 {
		return out, nil
	}
	minID := out[len(out)-1].ID
	ev, err := tx.QueryContext(ctx, `SELECT fe.finding_id, e.source, e.source_event_id FROM findings f
 JOIN finding_events fe ON fe.finding_id=f.id JOIN events e ON e.id=fe.event_id
 WHERE f.incident_id=? AND f.id>=? ORDER BY fe.finding_id, fe.ord`, incID, minID)
	if err != nil {
		return nil, classify(err, "read evidence")
	}
	defer ev.Close()
	for ev.Next() {
		var fid int64
		var r detect.EventRef
		if err := ev.Scan(&fid, &r.Source, &r.SourceEventID); err != nil {
			return nil, classify(err, "read evidence")
		}
		if i, ok := idx[fid]; ok && len(out[i].Finding.Evidence) < detect.MaxEvidence {
			out[i].Finding.Evidence = append(out[i].Finding.Evidence, r)
		}
	}
	return out, classify(ev.Err(), "read evidence")
}

func readNotes(ctx context.Context, tx *sql.Tx, incID int64) ([]Note, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, at, author, text FROM notes WHERE incident_id=? ORDER BY id DESC LIMIT ?`, incID, MaxIncidentFindings)
	if err != nil {
		return nil, classify(err, "read notes")
	}
	defer rows.Close()
	var out []Note
	for rows.Next() {
		var n Note
		var at int64
		if err := rows.Scan(&n.ID, &at, &n.Author, &n.Text); err != nil {
			return nil, classify(err, "read notes")
		}
		n.At = fromNanos(at)
		out = append(out, n)
	}
	return out, classify(rows.Err(), "read notes")
}

func readHistory(ctx context.Context, tx *sql.Tx, incID int64) ([]StatusChange, error) {
	rows, err := tx.QueryContext(ctx, `SELECT at, actor, from_status, to_status, reason FROM status_changes WHERE incident_id=? ORDER BY id DESC LIMIT ?`, incID, MaxIncidentFindings)
	if err != nil {
		return nil, classify(err, "read history")
	}
	defer rows.Close()
	var out []StatusChange
	for rows.Next() {
		var c StatusChange
		var at int64
		var from, to string
		if err := rows.Scan(&at, &c.Actor, &from, &to, &c.Reason); err != nil {
			return nil, classify(err, "read history")
		}
		c.At, c.From, c.To = fromNanos(at), Status(from), Status(to)
		out = append(out, c)
	}
	return out, classify(rows.Err(), "read history")
}

// IncidentEvidence returns the stored events linked to an incident, newest
// first (by row id). Limit 0 means 100; 1..MaxEvidencePage is accepted.
// before > 0 returns only events with row id < before (keyset paging).
func (s *SQLite) IncidentEvidence(ctx context.Context, id, before int64, limit int) ([]StoredEvent, error) {
	n, err := clampLimit(limit, 100, MaxEvidencePage)
	if err != nil {
		return nil, err
	}
	if before < 0 {
		return nil, fmt.Errorf("%w: evidence cursor", ErrInvalid)
	}
	if before == 0 {
		before = math.MaxInt64
	}
	var out []StoredEvent
	err = s.read(ctx, func(tx *sql.Tx) error {
		var one int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM incidents WHERE id=?`, id).Scan(&one); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return classify(err, "evidence")
		}
		rows, err := tx.QueryContext(ctx, `SELECT `+eventColsAs("e")+` FROM incident_events ie JOIN events e ON e.id=ie.event_id
 WHERE ie.incident_id=? AND ie.event_id<? ORDER BY ie.event_id DESC LIMIT ?`, id, before, n)
		if err != nil {
			return classify(err, "evidence")
		}
		out, err = scanEvents(rows, n)
		return err
	})
	return out, err
}

// SetStatus changes an incident's status and records who did it and why.
// Setting the current status again is a no-op. Resolving records the
// resolution time used by retention and clears any snooze; reopening
// clears the resolution time. Reopening (or
// acknowledging) a resolved incident is refused with ErrConflict while
// another unresolved incident tracks the same rule and group: new findings
// join only the newest one, so the reopened incident would never gain
// activity (RC-ENG-4).
func (s *SQLite) SetStatus(ctx context.Context, id int64, to Status, actor, reason string) error {
	if !validStatus(to) || !plainText(actor, 1, maxActor) || !plainText(reason, 0, maxReason) {
		return fmt.Errorf("%w: status change", ErrInvalid)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		var from, rule, group string
		var flood int64
		if err := tx.QueryRowContext(ctx, `SELECT status, rule_id, group_key, flood FROM incidents WHERE id=?`, id).Scan(&from, &rule, &group, &flood); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return classify(err, "read status")
		}
		if Status(from) == to {
			return nil
		}
		if Status(from) == StatusResolved {
			var other int64
			err := tx.QueryRowContext(ctx, `SELECT id FROM incidents INDEXED BY incidents_group
 WHERE rule_id=? AND group_key=? AND flood=? AND status<>'resolved' AND id<>? LIMIT 1`, rule, group, flood, id).Scan(&other)
			switch {
			case err == nil:
				return fmt.Errorf("%w: another unresolved incident tracks this group", ErrConflict)
			case !errors.Is(err, sql.ErrNoRows):
				return classify(err, "check group")
			}
		}
		now := s.now().UnixNano()
		resolvedAt := int64(0)
		q := `UPDATE incidents SET status=?, resolved_at=?, ack_new=0 WHERE id=?`
		if to == StatusResolved {
			resolvedAt = now
			// A resolved incident is not snoozed: a snooze left on it would
			// hide it again after a reopen (RCF-4). Cleared here so every
			// resolve path clears it in the same transaction.
			q = `UPDATE incidents SET status=?, resolved_at=?, ack_new=0, snoozed_until=0 WHERE id=?`
		}
		if _, err := tx.ExecContext(ctx, q, string(to), resolvedAt, id); err != nil {
			return classify(err, "set status")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO status_changes(incident_id, at, actor, from_status, to_status, reason) VALUES(?,?,?,?,?,?)`,
			id, now, actor, from, string(to), reason); err != nil {
			return classify(err, "record status")
		}
		return nil
	})
}

// AddNote appends a note. Text is 1..4096 bytes of UTF-8 (tab/LF/CR allowed,
// other control characters refused); it is stored as typed and must be
// escaped when rendered.
func (s *SQLite) AddNote(ctx context.Context, id int64, author, text string) (Note, error) {
	if !plainText(author, 1, 64) || !noteText(text) {
		return Note{}, fmt.Errorf("%w: note", ErrInvalid)
	}
	var n Note
	err := s.write(ctx, func(tx *sql.Tx) error {
		var one int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM incidents WHERE id=?`, id).Scan(&one); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return classify(err, "note")
		}
		at := s.now()
		r, err := tx.ExecContext(ctx, `INSERT INTO notes(incident_id, at, author, text) VALUES(?,?,?,?)`, id, at.UnixNano(), author, text)
		if err != nil {
			return classify(err, "insert note")
		}
		nid, err := r.LastInsertId()
		if err != nil {
			return classify(err, "insert note")
		}
		n = Note{ID: nid, At: fromNanos(at.UnixNano()), Author: author, Text: text}
		return nil
	})
	return n, err
}

// MaxSnooze bounds how far ahead an incident may be snoozed.
const MaxSnooze = 365 * 24 * time.Hour

// Snooze hides an incident from default listings until the given time.
// Zero until unsnoozes. Snoozed incidents still gain findings. until must be
// in the future and within MaxSnooze.
func (s *SQLite) Snooze(ctx context.Context, id int64, until time.Time, actor string) error {
	if !plainText(actor, 1, maxActor) {
		return fmt.Errorf("%w: actor", ErrInvalid)
	}
	now := s.now()
	if !until.IsZero() && (!until.After(now) || until.Sub(now) > MaxSnooze) {
		return fmt.Errorf("%w: snooze time", ErrInvalid)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, `UPDATE incidents SET snoozed_until=? WHERE id=?`, optTime(until), id)
		if err != nil {
			return classify(err, "snooze")
		}
		if n, err := r.RowsAffected(); err != nil {
			return classify(err, "snooze")
		} else if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// CountOpen counts unresolved (open and acknowledged) incidents by severity,
// including snoozed ones.
func (s *SQLite) CountOpen(ctx context.Context) (map[detect.Severity]int, error) {
	out := map[detect.Severity]int{}
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT severity, count(*) FROM incidents WHERE status IN ('open','acknowledged') GROUP BY severity`)
		if err != nil {
			return classify(err, "count")
		}
		defer rows.Close()
		for rows.Next() {
			var sev, n int64
			if err := rows.Scan(&sev, &n); err != nil {
				return classify(err, "count")
			}
			out[detect.Severity(sev)] = int(n)
		}
		return classify(rows.Err(), "count")
	})
	return out, err
}
