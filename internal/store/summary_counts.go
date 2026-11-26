package store

import (
	"context"
	"database/sql"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
)

// SummaryCounts are exact counts of the incidents that still need someone,
// by status and severity. Open holds status open only; Acknowledged holds
// status acknowledged only, so no incident is counted twice. Snoozed
// incidents are counted under their status. A severity outside
// detect.SevInfo..detect.SevCritical (never written by the store) is left
// out.
type SummaryCounts struct {
	Open         [detect.SevCritical + 1]int64
	Acknowledged [detect.SevCritical + 1]int64
}

// summaryCountsQuery reads both statuses in one statement through the
// status-leading index (incidents_status or incidents_resolved); resolved
// incidents are never read.
const summaryCountsQuery = `SELECT status, severity, count(*) FROM incidents WHERE status IN ('open','acknowledged') GROUP BY status, severity`

// SummaryCounts counts open and acknowledged incidents by severity in one
// read transaction, so the two numbers come from the same snapshot. The
// result is exact: nothing is paged or capped.
func (s *SQLite) SummaryCounts(ctx context.Context) (SummaryCounts, error) {
	var out SummaryCounts
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, summaryCountsQuery)
		if err != nil {
			return classify(err, "count")
		}
		defer rows.Close()
		for rows.Next() {
			var status string
			var sev, n int64
			if err := rows.Scan(&status, &sev, &n); err != nil {
				return classify(err, "count")
			}
			if sev < int64(detect.SevInfo) || sev > int64(detect.SevCritical) {
				continue
			}
			switch Status(status) {
			case StatusOpen:
				out.Open[sev] = n
			case StatusAck:
				out.Acknowledged[sev] = n
			}
		}
		return classify(rows.Err(), "count")
	})
	if err != nil {
		return SummaryCounts{}, err
	}
	return out, nil
}
