package store

import (
	"context"
	"database/sql"
	"math"
	"slices"
)

// Rollups (migration 2) keep coverage counts and time-range search bounded
// on large databases:
//
//   - event_minutes: stored events per (source, receipt minute). Kept equal
//     to a count over events: ApplyBatch adds what it inserted, and the
//     events_minutes_delete trigger subtracts every deleted row, whatever
//     code path deletes it.
//   - event_blocks: a zone map. For every block of 1<<blockShift row ids
//     it holds [min_received, max_received] covering the receipt time of
//     every event in the block. ApplyBatch widens it in the same
//     transaction as the insert; deletes may leave it wider than the rows
//     left, which only costs a little extra scanning, never a missed row.
//
// Not guaranteed: an attacker who can write the database file can make
// both wrong (data tampering is out of scope, see SQLite).
const (
	minuteNanos = int64(60e9)
	blockShift  = 12 // 4096 row ids per zone-map block

	// backfillFlush bounds the (source, minute) map held while migrating.
	backfillFlush = 1 << 16
)

type minuteKey struct {
	source string
	minute int64
}

type blockSpan struct {
	block, minR, maxR int64
}

// rollup accumulates one batch's inserted events.
type rollup struct {
	minutes map[minuteKey]int64
	blocks  []blockSpan // ascending block (row ids only grow)
}

func (r *rollup) add(id int64, source string, received int64) {
	if r.minutes == nil {
		r.minutes = make(map[minuteKey]int64, 4)
	}
	r.minutes[minuteKey{source, received / minuteNanos}]++
	b := id >> blockShift
	if n := len(r.blocks); n > 0 && r.blocks[n-1].block == b {
		last := &r.blocks[n-1]
		last.minR, last.maxR = min(last.minR, received), max(last.maxR, received)
		return
	}
	r.blocks = append(r.blocks, blockSpan{b, received, received})
}

// write upserts the accumulated rollups inside tx.
func (r *rollup) write(ctx context.Context, tx *sql.Tx) error {
	if len(r.minutes) > 0 {
		st, err := tx.PrepareContext(ctx, `INSERT INTO event_minutes(source, minute, n) VALUES(?,?,?)
 ON CONFLICT(source, minute) DO UPDATE SET n=n+excluded.n`)
		if err != nil {
			return classify(err, "prepare rollup")
		}
		defer st.Close()
		for k, n := range r.minutes {
			if _, err := st.ExecContext(ctx, k.source, k.minute, n); err != nil {
				return classify(err, "write rollup")
			}
		}
	}
	if len(r.blocks) > 0 {
		st, err := tx.PrepareContext(ctx, `INSERT INTO event_blocks(block, min_received, max_received) VALUES(?,?,?)
 ON CONFLICT(block) DO UPDATE SET min_received=min(min_received, excluded.min_received),
 max_received=max(max_received, excluded.max_received)`)
		if err != nil {
			return classify(err, "prepare zone map")
		}
		defer st.Close()
		for _, b := range r.blocks {
			if _, err := st.ExecContext(ctx, b.block, b.minR, b.maxR); err != nil {
				return classify(err, "write zone map")
			}
		}
	}
	return nil
}

// backfillRollups builds both rollups from the events already stored
// (migration 2). It streams the table once in row id order; memory is
// bounded by backfillFlush entries.
func backfillRollups(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, source, received FROM events ORDER BY id`)
	if err != nil {
		return classify(err, "backfill rollups")
	}
	defer rows.Close()
	var r rollup
	flush := func() error {
		err := r.write(ctx, tx)
		clear(r.minutes)
		r.blocks = r.blocks[:0]
		return err
	}
	for rows.Next() {
		var id, recv int64
		var src string
		if err := rows.Scan(&id, &src, &recv); err != nil {
			return classify(err, "backfill rollups")
		}
		r.add(id, src, recv)
		if len(r.minutes) >= backfillFlush || len(r.blocks) >= backfillFlush {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return classify(err, "backfill rollups")
	}
	return flush()
}

// ceilMinute is the first minute index whose start is at or after ns.
func ceilMinute(ns int64) int64 {
	if ns <= 0 {
		return 0
	}
	m := ns / minuteNanos
	if ns%minuteNanos != 0 {
		m++
	}
	return m
}

// eventsSince counts stored events per source with received >= since:
// whole minutes from event_minutes, plus an exact count of the partial
// minute before the first whole one (an index range over at most one
// minute of events). The result holds only sources with events.
func eventsSince(ctx context.Context, tx *sql.Tx, ids []string, since int64) (map[string]int64, error) {
	out := make(map[string]int64, len(ids))
	m0 := ceilMinute(since)
	if edge := m0 * minuteNanos; since < edge && edge > 0 {
		rows, err := tx.QueryContext(ctx, `SELECT source, count(*) FROM events WHERE received>=? AND received<? GROUP BY source`, since, edge)
		if err != nil {
			return nil, classify(err, "source stats")
		}
		for rows.Next() {
			var src string
			var n int64
			if err := rows.Scan(&src, &n); err != nil {
				rows.Close()
				return nil, classify(err, "source stats")
			}
			out[src] += n
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, classify(err, "source stats")
		}
	}
	st, err := tx.PrepareContext(ctx, `SELECT coalesce(sum(n),0) FROM event_minutes WHERE source=? AND minute>=?`)
	if err != nil {
		return nil, classify(err, "source stats")
	}
	defer st.Close()
	for _, id := range ids {
		var n int64
		if err := st.QueryRowContext(ctx, id, m0).Scan(&n); err != nil {
			return nil, classify(err, "source stats")
		}
		out[id] += n
	}
	return out, nil
}

// idRange is an inclusive row id range.
type idRange struct{ lo, hi int64 }

// timeRanges returns, newest first, the merged row id ranges of the zone
// map blocks that may hold an event with lo <= received < hi and
// id < before (before 0 = no bound). Every such event lies in one of them.
func timeRanges(ctx context.Context, tx querier, lo, hi, before int64) ([]idRange, error) {
	maxBlock := int64(math.MaxInt64 >> blockShift)
	if before > 0 {
		maxBlock = (before - 1) >> blockShift
	}
	rows, err := tx.QueryContext(ctx, `SELECT block FROM event_blocks WHERE block<=? AND max_received>=? AND min_received<? ORDER BY block DESC`,
		maxBlock, lo, hi)
	if err != nil {
		return nil, classify(err, "search events")
	}
	defer rows.Close()
	var out []idRange
	for rows.Next() {
		var b int64
		if err := rows.Scan(&b); err != nil {
			return nil, classify(err, "search events")
		}
		r := idRange{b << blockShift, (b+1)<<blockShift - 1}
		if n := len(out); n > 0 && out[n-1].lo == r.hi+1 {
			out[n-1].lo = r.lo
			continue
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, classify(err, "search events")
	}
	return out, nil
}

// topIDs keeps the n largest ids seen, for merging per-address results.
type topIDs struct {
	n   int
	ids []int64
}

func (t *topIDs) add(ids ...int64) {
	t.ids = append(t.ids, ids...)
	if len(t.ids) >= 2*t.n {
		t.trim()
	}
}

func (t *topIDs) trim() {
	slices.SortFunc(t.ids, func(a, b int64) int {
		switch {
		case a > b:
			return -1
		case a < b:
			return 1
		}
		return 0
	})
	t.ids = slices.Compact(t.ids)
	if len(t.ids) > t.n {
		t.ids = t.ids[:t.n]
	}
}

// floor is the smallest id that can still enter the top n (0 = any).
func (t *topIDs) floor() int64 {
	if len(t.ids) < t.n {
		return 0
	}
	t.trim()
	return t.ids[len(t.ids)-1]
}
