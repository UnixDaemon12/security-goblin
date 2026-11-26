package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
)

// Changes reads one page of the change feed in one snapshot (see the
// Changes type). Cost per page: two primary-key range scans of at most
// limit rows, at most five index seeks per distinct incident with new
// findings (findings_incident_sev), and one primary-key read per incident
// summary returned.
func (s *SQLite) Changes(ctx context.Context, afterFinding, afterStatus int64, limit int) (Changes, error) {
	n, err := clampLimit(limit, MaxChangePage, MaxChangePage)
	if err != nil {
		return Changes{}, err
	}
	if afterFinding < 0 || afterStatus < 0 {
		return Changes{}, fmt.Errorf("%w: change cursor", ErrInvalid)
	}
	var out Changes
	err = s.read(ctx, func(tx *sql.Tx) error {
		out = Changes{FindingsHigh: afterFinding, StatusHigh: afterStatus, Incidents: map[int64]IncidentSummary{}}
		if err := readFindingChanges(ctx, tx, afterFinding, n, &out); err != nil {
			return err
		}
		if err := readStatusChanges(ctx, tx, afterStatus, n, &out); err != nil {
			return err
		}
		want := map[int64]bool{}
		for _, f := range out.Findings {
			if f.Raised {
				want[f.IncidentID] = true
			}
		}
		for _, c := range out.Status {
			if c.From == StatusResolved && c.To != StatusResolved {
				want[c.IncidentID] = true
			}
		}
		for id := range want {
			is, err := scanIncident(tx.QueryRowContext(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id=?`, id))
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return classify(err, "change feed incident")
			}
			out.Incidents[id] = is
		}
		return nil
	})
	if err != nil {
		return Changes{}, err
	}
	return out, nil
}

func readFindingChanges(ctx context.Context, tx *sql.Tx, after int64, n int, out *Changes) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, incident_id, severity FROM findings WHERE id>? ORDER BY id LIMIT ?`, after, n)
	if err != nil {
		return classify(err, "change feed findings")
	}
	for rows.Next() {
		var f FindingChange
		var sev int64
		if err := rows.Scan(&f.Seq, &f.IncidentID, &sev); err != nil {
			rows.Close()
			return classify(err, "change feed findings")
		}
		f.Severity = detect.Severity(sev)
		out.Findings = append(out.Findings, f)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return classify(err, "change feed findings")
	}
	rows.Close()
	if len(out.Findings) > 0 {
		out.FindingsHigh = out.Findings[len(out.Findings)-1].Seq
	}
	out.FindingsMore = len(out.Findings) == n
	// first[inc][sev] is the incident's lowest finding id with that
	// severity (0 = none): a finding raised its incident when an earlier
	// finding exists and none of the earlier ones is at its severity or
	// above.
	first := map[int64]*[detect.SevCritical + 1]int64{}
	stmt, err := tx.PrepareContext(ctx, `SELECT coalesce(min(id),0) FROM findings WHERE incident_id=? AND severity=?`)
	if err != nil {
		return classify(err, "change feed seek")
	}
	defer stmt.Close()
	for i := range out.Findings {
		f := &out.Findings[i]
		m, ok := first[f.IncidentID]
		if !ok {
			m = new([detect.SevCritical + 1]int64)
			for sev := detect.SevInfo; sev <= detect.SevCritical; sev++ {
				if err := stmt.QueryRowContext(ctx, f.IncidentID, int64(sev)).Scan(&m[sev]); err != nil {
					return classify(err, "change feed seek")
				}
			}
			first[f.IncidentID] = m
		}
		earlier, atOrAbove := false, false
		for sev := detect.SevInfo; sev <= detect.SevCritical; sev++ {
			if m[sev] > 0 && m[sev] < f.Seq {
				earlier = true
				if sev >= f.Severity {
					atOrAbove = true
				}
			}
		}
		f.Raised = earlier && !atOrAbove
	}
	return nil
}

func readStatusChanges(ctx context.Context, tx *sql.Tx, after int64, n int, out *Changes) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, incident_id, at, actor, from_status, to_status FROM status_changes WHERE id>? ORDER BY id LIMIT ?`, after, n)
	if err != nil {
		return classify(err, "change feed status")
	}
	defer rows.Close()
	for rows.Next() {
		var c StatusChangeEntry
		var at int64
		var from, to string
		if err := rows.Scan(&c.Seq, &c.IncidentID, &at, &c.Actor, &from, &to); err != nil {
			return classify(err, "change feed status")
		}
		c.At, c.From, c.To = fromNanos(at), Status(from), Status(to)
		out.Status = append(out.Status, c)
	}
	if err := rows.Err(); err != nil {
		return classify(err, "change feed status")
	}
	if len(out.Status) > 0 {
		out.StatusHigh = out.Status[len(out.Status)-1].Seq
	}
	out.StatusMore = len(out.Status) == n
	return nil
}

// ChangeSeqAt returns the highest finding and status-change ids recorded at
// or before t. It scans both tables (no index on the recorded times): it is
// called once, to upgrade a notifier position written by an older build.
func (s *SQLite) ChangeSeqAt(ctx context.Context, t time.Time) (int64, int64, error) {
	at := clampNanos(t)
	var f, st int64
	err := s.read(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(id),0) FROM findings WHERE recorded<=?`, at).Scan(&f); err != nil {
			return classify(err, "change feed position")
		}
		return classify(tx.QueryRowContext(ctx, `SELECT coalesce(max(id),0) FROM status_changes WHERE at<=?`, at).Scan(&st), "change feed position")
	})
	return f, st, err
}

// ChangeMarks holds change-feed positions read in one snapshot (see
// SQLite.ChangeMarks).
type ChangeMarks struct {
	// FindingHigh, StatusHigh and IncidentHigh are the highest finding,
	// status-change and incident ids stored (0 when a table is empty).
	FindingHigh, StatusHigh, IncidentHigh int64
	// FindingFloor and StatusFloor are set only when ChangeMarks is given a
	// non-zero time t: one below the lowest id of a row recorded after t,
	// or the matching High when there is none. Every row recorded after t
	// has an id above the floor, whatever the clock did between rows, so a
	// reader that starts at the floor sees each such row at least once.
	FindingFloor, StatusFloor int64
}

// ChangeMarks reads the highest finding, status-change and incident ids,
// and with a non-zero t the at-least-once floors at t, in one read
// transaction, so no row committed between the reads can fall behind one
// position and ahead of another. The highs are primary-key lookups; the
// floors scan both tables (no index on the recorded times) and exist only
// to upgrade a time-based notifier position written by an older build.
func (s *SQLite) ChangeMarks(ctx context.Context, t time.Time) (ChangeMarks, error) {
	var m ChangeMarks
	err := s.read(ctx, func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql string
			dst *int64
		}{
			{`SELECT coalesce(max(id),0) FROM findings`, &m.FindingHigh},
			{`SELECT coalesce(max(id),0) FROM status_changes`, &m.StatusHigh},
			{`SELECT coalesce(max(id),0) FROM incidents`, &m.IncidentHigh},
		} {
			if err := tx.QueryRowContext(ctx, q.sql).Scan(q.dst); err != nil {
				return classify(err, "change feed marks")
			}
		}
		if t.IsZero() {
			return nil
		}
		at := clampNanos(t)
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(min(id)-1,?) FROM findings WHERE recorded>?`, m.FindingHigh, at).Scan(&m.FindingFloor); err != nil {
			return classify(err, "change feed marks")
		}
		return classify(tx.QueryRowContext(ctx, `SELECT coalesce(min(id)-1,?) FROM status_changes WHERE at>?`, m.StatusHigh, at).Scan(&m.StatusFloor), "change feed marks")
	})
	if err != nil {
		return ChangeMarks{}, err
	}
	return m, nil
}
