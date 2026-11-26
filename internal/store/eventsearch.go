package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// CIDR search bounds. Package variables only so tests can lower them;
// they are not configurable.
var (
	// cidrDistinctMax is the most distinct addresses a CIDR search merges
	// address by address (each read newest first from events_remote).
	cidrDistinctMax = 256
	// cidrWindow is the row id window a wide CIDR search (more distinct
	// addresses) scans at a time, newest first.
	cidrWindow int64 = 16384
	// cidrIndexMax: a wide CIDR search whose newest window did not fill
	// the page reads the rest from events_remote (sorted by row id) only
	// when the range holds at most this many entries; otherwise it goes
	// on scanning row id windows under the request's budget.
	cidrIndexMax int64 = 1 << 16
	// cidrChunkFirst is the first chunk of one address's index entries
	// the merge reads; each later chunk of that address is four times as
	// large, up to eqChunkMax. Every address is read once before a
	// request may stop at its budget (so the cursor moves), which costs at
	// most cidrDistinctMax x cidrChunkFirst entries.
	cidrChunkFirst int64 = 64
)

// querier is what a search reads through: the reader connection of
// readDetached (or, in tests, a transaction).
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	PrepareContext(ctx context.Context, query string) (*sql.Stmt, error)
}

// eventQuery is a validated EventFilter.
type eventQuery struct {
	where  []string // source/kind/subject conditions
	args   []any
	eqs    []eqCond // the same conditions, with their (column, id) index
	lo, hi []byte   // remote ipKey range; nil = no remote filter
	since  int64    // received >= since
	until  int64    // received < until
	timed  bool     // Since or Until set
	before int64    // id < before; 0 = none
	limit  int
	budget *searchBudget
}

// Per-request search budget (R12-3). A search with several equality
// filters may have to read many index entries to find few or no matches;
// past either bound it stops and returns what it found with a cursor
// (EventPage.Partial, EventPage.Next) instead of reading on. Both are
// package variables only so tests can lower them; they are not
// configurable.
var (
	// searchTimeBudget bounds one request's index walk (checked between
	// chunks; one chunk is at most eqChunkMax entries, about 20 ms).
	searchTimeBudget = 250 * time.Millisecond
	// searchEntryBudget bounds the index entries one request walks
	// (chunk entries, and leapfrog seeks at intersectSeekCost each);
	// about 1.3 us each when the walk probes another index.
	searchEntryBudget int64 = 1 << 18
	// eqChunkFirst and eqChunkMax bound one chunk of eqQuery's walk: the
	// first holds max(eqChunkFirst, 4 x limit) entries, each later one
	// four times as many, up to eqChunkMax.
	eqChunkFirst int64 = 1024
	eqChunkMax   int64 = 16384
)

// intersectSeekCost is what one leapfrog seek (about 4 us) costs against
// searchEntryBudget (about 1.3 us an entry).
const intersectSeekCost = 3

// searchBudget is one request's remaining budget. now is the monotonic
// clock (time.Now): a wall-clock step does not end or extend it.
type searchBudget struct {
	ctx      context.Context // the request's; nil = never cancelled
	deadline time.Time
	entries  int64
	stopped  bool  // the budget ran out: the page is partial
	next     int64 // with stopped: the BeforeID that continues the search
}

func newSearchBudget() *searchBudget {
	return &searchBudget{deadline: time.Now().Add(searchTimeBudget), entries: searchEntryBudget}
}

// spend charges n entries and reports whether the budget is still open.
func (b *searchBudget) spend(n int64) bool {
	if b == nil {
		return true
	}
	b.entries -= n
	if b.ctx != nil && b.ctx.Err() != nil {
		return false
	}
	return b.entries > 0 && time.Now().Before(b.deadline)
}

// stop marks the search partial: every event with row id at or above
// next has been examined.
func (b *searchBudget) stop(next int64) {
	if b != nil {
		b.stopped, b.next = true, next
	}
}

// EventPage is a SearchEventsPage result. Events are newest first.
// Partial reports that the search stopped at its per-request budget
// (time and index entries examined) before the page was full: every event
// with row id at or above Next was examined and every match there is in
// Events, but older matches may exist. Passing Next as BeforeID continues
// the search where it stopped. Next is 0 when Partial is false.
type EventPage struct {
	Events  []StoredEvent
	Partial bool
	Next    int64
}

// SearchEvents returns events matching every set filter, newest first, with
// keyset pagination on BeforeID. Limit 0 means 100; 1..MaxEventPage is
// accepted. Remote is an exact address or a CIDR prefix. Since/Until bound
// the trusted receipt time (inclusive, exclusive).
//
// Cost: a time range alone is answered from the event_blocks zone map and
// a row id scan of the blocks that may match (near-linear in Limit while
// receipt order follows insert order). A CIDR prefix with at most
// cidrDistinctMax distinct stored addresses merges each address's newest
// rows from its index; a wider one scans the newest cidrWindow row ids and,
// if that does not fill the page, reads the address index (linear in the
// older matches).
//
// A search with several equality filters (and the single-filter walk of a
// time bound) is bounded per request by searchTimeBudget and
// searchEntryBudget: past either it returns the matches found so far.
// SearchEvents cannot tell the caller so; SearchEventsPage can, and every
// caller that pages must use it (a short page from SearchEvents is not
// proof that no older match exists).
func (s *SQLite) SearchEvents(ctx context.Context, f EventFilter) ([]StoredEvent, error) {
	p, err := s.SearchEventsPage(ctx, f)
	return p.Events, err
}

// SearchEventsPage is SearchEvents, reporting a search stopped at its
// per-request budget (EventPage.Partial) and the cursor that continues it.
func (s *SQLite) SearchEventsPage(ctx context.Context, f EventFilter) (EventPage, error) {
	out, b, err := s.searchEvents(ctx, f)
	if err != nil {
		return EventPage{}, err
	}
	p := EventPage{Events: out}
	if b.stopped && len(out) < b.limit {
		p.Partial, p.Next = true, b.next
	}
	return p, nil
}

// pageBudget is a request's budget and its page size.
type pageBudget struct {
	*searchBudget
	limit int
}

func (s *SQLite) searchEvents(ctx context.Context, f EventFilter) ([]StoredEvent, pageBudget, error) {
	limit, err := clampLimit(f.Limit, 100, MaxEventPage)
	if err != nil {
		return nil, pageBudget{}, err
	}
	q := eventQuery{limit: limit, since: math.MinInt64, until: math.MaxInt64, budget: newSearchBudget()}
	pb := pageBudget{q.budget, limit}
	if f.Source != "" {
		if !event.ValidID(f.Source) {
			return nil, pb, fmt.Errorf("%w: source filter", ErrInvalid)
		}
		q.where = append(q.where, "source=?")
		q.args = append(q.args, f.Source)
		q.eqs = append(q.eqs, eqCond{"events_source", "source", f.Source})
	}
	if f.Kind != "" {
		if !event.ValidKind(f.Kind) {
			return nil, pb, fmt.Errorf("%w: kind filter", ErrInvalid)
		}
		q.where = append(q.where, "kind=?")
		q.args = append(q.args, string(f.Kind))
		q.eqs = append(q.eqs, eqCond{"events_kind", "kind", string(f.Kind)})
	}
	if f.Subject != "" {
		if !plainText(f.Subject, 1, event.MaxTextLen) {
			return nil, pb, fmt.Errorf("%w: subject filter", ErrInvalid)
		}
		q.where = append(q.where, "subject=?")
		q.args = append(q.args, f.Subject)
		q.eqs = append(q.eqs, eqCond{"events_subject", "subject", f.Subject})
	}
	if f.Remote != "" {
		if q.lo, q.hi, err = prefixRange(f.Remote); err != nil {
			return nil, pb, err
		}
	}
	if !f.Since.IsZero() {
		q.since, q.timed = clampNanos(f.Since), true
	}
	if !f.Until.IsZero() {
		q.until, q.timed = clampNanos(f.Until), true
	}
	if f.BeforeID < 0 {
		return nil, pb, fmt.Errorf("%w: cursor", ErrInvalid)
	}
	q.before = f.BeforeID

	var out []StoredEvent
	q.budget.ctx = ctx
	err = s.readDetached(ctx, func(qctx context.Context, tx querier) error {
		var err error
		switch {
		case q.lo != nil && string(q.lo) != string(q.hi):
			out, err = searchCIDR(qctx, tx, &q)
		case q.timed:
			out, err = searchTimed(qctx, tx, &q)
		default:
			out, err = searchPlain(qctx, tx, &q)
		}
		return err
	})
	if err == nil {
		// A request cancelled mid-search stopped at its budget check:
		// report the cancellation, not a partial page.
		if cerr := ctx.Err(); cerr != nil {
			err = fmt.Errorf("store: search events: %w", cerr)
		}
	}
	if err != nil {
		return nil, pb, err
	}
	return out, pb, nil
}

// searchPlain answers filters without a CIDR range or time bound from the
// matching (column, id) index or the primary key; two or more equality
// filters are intersected over their indexes (searchIntersect).
func searchPlain(ctx context.Context, tx querier, q *eventQuery) ([]StoredEvent, error) {
	eqs := q.allEqs()
	switch len(eqs) {
	case 0:
		return plainQuery(ctx, tx, q)
	case 1:
		return eqQuery(ctx, tx, q, eqs, 0, nil, nil)
	}
	return searchIntersect(ctx, tx, q, eqs)
}

// allEqs is q's equality conditions with an exact remote address.
func (q *eventQuery) allEqs() []eqCond {
	if q.lo == nil {
		return q.eqs
	}
	return append(q.eqs[:len(q.eqs):len(q.eqs)], eqCond{"events_remote", "remote_ip", q.lo})
}

// plainQuery reads the newest events (no filter) in primary key order.
func plainQuery(ctx context.Context, tx querier, q *eventQuery) ([]StoredEvent, error) {
	return queryEvents(ctx, tx, `SELECT `+eventCols+` FROM events NOT INDEXED`+condOrdered(q, nil)+` ORDER BY id DESC LIMIT ?`,
		argsOrdered(q, nil, q.limit), q.limit)
}

// eqQuery reads the newest events matching every condition of eqs and
// extra from eqs[pick]'s (column, id) index, named in the statement: the
// planner's choice depended on statistics that PRAGMA optimize samples at
// Close, and skewed ones made it walk the identity index with a sort or
// the whole table (Linux gate r8: a no-match source and subject search
// took 400 ms at p95). The other equality conditions are probes of their
// own (column, id) index, and extra may name only the row id, so the walk
// reads index entries only: table rows are read for the candidates it
// returns, a page at a time, where the time bound (if any) is checked.
// extra and xargs must use the row id alone (e.id).
func eqQuery(ctx context.Context, tx querier, q *eventQuery, eqs []eqCond, pick int, extra []string, xargs []any) ([]StoredEvent, error) {
	var out []StoredEvent
	before := q.before
	chunk := max(eqChunkFirst, 4*int64(q.limit))
	for {
		// The chunk is the next chunk entries of eqs[pick]'s index below
		// before (inside extra): [floor, before). floor 0: fewer remain.
		floor, err := eqChunkFloor(ctx, tx, eqs[pick], extra, xargs, before, chunk)
		if err != nil {
			return nil, err
		}
		got, err := eqWalk(ctx, tx, q, eqs, pick, extra, xargs, before, floor, q.limit-len(out))
		if err != nil {
			return nil, err
		}
		out = append(out, got...)
		if len(out) >= q.limit || floor <= 1 {
			return out, nil
		}
		// Every entry in [floor, before) was examined.
		if !q.budget.spend(chunk) {
			q.budget.stop(floor)
			return out, nil
		}
		before = floor
		chunk = min(chunk*4, max(eqChunkMax, chunk))
	}
}

// eqWalkHook, set only by tests, sees each chunk eqQuery walks.
var eqWalkHook func(before, floor int64)

// eqChunkFloor returns the row id of the n-th newest entry of c's
// covering index below before (0: none) inside extra, or 0 when fewer
// than n remain. It reads index entries only.
func eqChunkFloor(ctx context.Context, tx querier, c eqCond, extra []string, xargs []any, before, n int64) (int64, error) {
	w := append([]string{"e." + c.col + "=?"}, extra...)
	args := append([]any{c.val}, xargs...)
	if before > 0 {
		w = append(w, "e.id<?")
		args = append(args, before)
	}
	var floor int64
	err := tx.QueryRowContext(ctx, `SELECT e.id FROM events AS e INDEXED BY `+c.idx+` WHERE `+strings.Join(w, " AND ")+
		` ORDER BY e.id DESC LIMIT 1 OFFSET ?`, append(args, n-1)...).Scan(&floor)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, classify(err, "search events")
	}
	return floor, nil
}

// eqWalk reads up to want matches among eqs[pick]'s index entries in
// [floor, before) (floor 0: no lower bound, before 0: no upper bound),
// newest first: candidate row ids a page at a time (index entries and
// probes only), then their rows, where the time bound is checked.
func eqWalk(ctx context.Context, tx querier, q *eventQuery, eqs []eqCond, pick int, extra []string, xargs []any, before, floor int64, want int) ([]StoredEvent, error) {
	if eqWalkHook != nil {
		eqWalkHook(before, floor)
	}
	if floor > 0 {
		extra = append(extra[:len(extra):len(extra)], "e.id>=?")
		xargs = append(xargs[:len(xargs):len(xargs)], floor)
	}
	var out []StoredEvent
	page := want
	for len(out) < want {
		query, args := eqIDsSQL(eqs, pick, extra, xargs, before, page)
		ids, err := queryIDs(ctx, tx, query, args)
		if err != nil || len(ids) == 0 {
			return out, err
		}
		rows, err := eventsByIDTimed(ctx, tx, ids, q)
		if err != nil {
			return nil, err
		}
		out = append(out, rows[:min(len(rows), want-len(out))]...)
		if len(ids) < page {
			break
		}
		before = ids[len(ids)-1]
		if len(rows) < len(ids) {
			// The time bound dropped candidates (row ids at the edge of
			// its blocks): read larger pages from here.
			page = min(page*2, eqTimedPage)
		}
	}
	return out, nil
}

// eqTimedPage bounds the candidate page eqQuery reads at once when the
// time bound drops candidates (they are dropped after reading their row).
const eqTimedPage = 1024

// eqIDsSQL renders eqQuery's candidate statement: row ids only, from
// eqs[pick]'s covering index, newest first, below before (0: no bound).
// Index and column names are constants of this file (eqCond), never input.
func eqIDsSQL(eqs []eqCond, pick int, extra []string, xargs []any, before int64, limit int) (string, []any) {
	c := eqs[pick]
	w := []string{"e." + c.col + "=?"}
	args := []any{c.val}
	for i, o := range eqs {
		if i == pick {
			continue
		}
		w = append(w, "EXISTS(SELECT 1 FROM events x INDEXED BY "+o.idx+" WHERE x."+o.col+"=? AND x.id=e.id)")
		args = append(args, o.val)
	}
	w = append(w, extra...)
	args = append(args, xargs...)
	if before > 0 {
		w = append(w, "e.id<?")
		args = append(args, before)
	}
	return `SELECT e.id FROM events AS e INDEXED BY ` + c.idx + ` WHERE ` + strings.Join(w, " AND ") +
		` ORDER BY e.id DESC LIMIT ?`, append(args, limit)
}

// eventsByIDTimed reads the events with these ids, newest first, keeping
// only those inside q's time bound when it has one.
func eventsByIDTimed(ctx context.Context, tx querier, ids []int64, q *eventQuery) ([]StoredEvent, error) {
	if !q.timed || len(ids) == 0 {
		return eventsByID(ctx, tx, ids)
	}
	ph := strings.Repeat(",?", len(ids))[1:]
	args := make([]any, 0, len(ids)+2)
	for _, id := range ids {
		args = append(args, id)
	}
	return queryEvents(ctx, tx, `SELECT `+eventCols+` FROM events WHERE id IN (`+ph+`) AND +received>=? AND +received<? ORDER BY id DESC`,
		append(args, q.since, q.until), len(ids))
}

// Bounds of pickEq's counts: it counts each condition's index entries in
// rounds of pickCountFirst, then four times as many, up to pickCountMax
// after the leapfrog found the matches sparse, and up to pickCountTimed
// for a time-bounded search (where they may be dense: the walk then fills
// the page early whichever condition it reads).
const (
	pickCountFirst = 1024
	pickCountMax   = 1 << 20
	pickCountTimed = 1 << 16
)

// pickEq returns the index into eqs of the condition with (within a
// factor of four) the fewest index entries with row id in [lo, hi]: it
// counts every condition's covering index up to a bound that grows by
// four each round, and the first to stay under it wins. The counts read
// index entries only (no table rows), at most about 5 x len(eqs) times
// the winner's entries (maxCount each at most, a power of four times
// pickCountFirst). It also returns the winner's count (maxCount, and the
// first condition, when every count reached it); 0 means no event in
// [lo, hi] matches that condition, so none matches them all.
func pickEq(ctx context.Context, tx querier, eqs []eqCond, lo, hi, maxCount int64) (int, int64, error) {
	if len(eqs) < 2 {
		return 0, 0, nil
	}
	for n := int64(pickCountFirst); ; n *= 4 {
		for i, c := range eqs {
			var got int64
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM events INDEXED BY `+c.idx+` WHERE `+c.col+
				`=? AND id BETWEEN ? AND ? LIMIT ?)`, c.val, lo, hi, n).Scan(&got); err != nil {
				return 0, 0, classify(err, "search events")
			}
			if got < n {
				return i, got, nil
			}
		}
		if n >= maxCount {
			return 0, maxCount, nil
		}
	}
}

// searchSeekHook, set only by tests, runs once per searchIntersect query.
var searchSeekHook func()

// leapfrogHook, set only by tests, sees each leapfrog run's seeks as far
// as its returned rows show them (the matches and where it stopped) and
// whether it stopped at a bound.
var leapfrogHook func(seeks int64, stopped bool)

// eqCond is one equality filter and its (column, id) index. idx and col
// are constants of this file, never input.
type eqCond struct {
	idx, col string
	val      any
}

// searchIntersect returns the newest rows matching every condition by a
// leapfrog over the conditions' (column, id) indexes, run inside SQLite as
// one recursive query: each step is one covering-index seek for the
// highest id at or below the current candidate (lowered by one after a
// match), so the cost follows how the matching id sets interleave, not how
// many rows one condition matches. The planner can use only one of these
// indexes per query and walked every row of the one it chose when the
// intersection was empty (v7: source plus subject with no match took about
// half a second on a 1.75M-event store).
//
// Rows of lf alternate: t=0 holds c the candidate, i the condition the
// next step seeks, a how many conditions in a row agree on c, m whether c
// matched them all, n the matches so far and s the seeks so far; t=1 adds
// x, the seek's result (one index seek per t=1 row). Steps stop when a
// condition has no lower id, at q.limit matches, or at
// intersectStepBudget seeks. Every match above the last candidate has
// been found (each seek skips only ids that fail its condition).
func searchIntersect(ctx context.Context, tx querier, q *eventQuery, eqs []eqCond) ([]StoredEvent, error) {
	var top sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT max(id) FROM events WHERE id<=?`, intersectStart(q)).Scan(&top); err != nil {
		return nil, classify(err, "search events")
	}
	if !top.Valid {
		return nil, nil
	}
	if searchSeekHook != nil {
		searchSeekHook()
	}
	ids, pos, stopped, paying, err := leapfrog(ctx, tx, q.limit, eqs, top.Int64, intersectStepBudget, intersectStepBudget)
	if err != nil || !stopped || len(ids) >= q.limit || pos <= 0 {
		return finishIntersect(ctx, tx, ids, err)
	}
	// Past the budget, the condition with the fewest entries at or below
	// pos (pickEq: index entries only, about 50 ns each) bounds the rest:
	// the leapfrog goes on only while its seeks pass at least
	// intersectMinSkip ids each, and for at most a quarter of those
	// entries in seeks (intersectCapDiv); then a walk of that condition's
	// index, probing the others', finishes (v11, Linux gate r8: a no-match
	// search whose rarer condition interleaved with the other kept the
	// leapfrog seeking, at about 4 us a seek, for 400 ms).
	pick, fewest, err := pickEq(ctx, tx, eqs, 1, pos, pickCountMax)
	if err != nil || fewest == 0 {
		return finishIntersect(ctx, tx, ids, err)
	}
	// The leapfrog's seeks count against the request's budget
	// (intersectSeekCost entries each): the second run gets at most what
	// is left of it, and the walk below always reads one chunk.
	q.budget.spend(intersectStepBudget * intersectSeekCost)
	if more := min(fewest/intersectCapDiv-intersectStepBudget, q.budget.entries/intersectSeekCost); paying && more > 0 {
		q.budget.spend(more * intersectSeekCost)
		var got []int64
		got, pos, stopped, _, err = leapfrog(ctx, tx, q.limit-len(ids), eqs, pos, 0, more)
		ids = append(ids, got...)
		if err != nil || !stopped || len(ids) >= q.limit || pos <= 0 {
			return finishIntersect(ctx, tx, ids, err)
		}
	}
	out, err := eventsByID(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	rest := *q
	rest.before, rest.limit = pos+1, q.limit-len(out)
	more, err := eqQuery(ctx, tx, &rest, eqs, pick, nil, nil)
	if err != nil {
		return nil, err
	}
	return append(out, more...), nil
}

func finishIntersect(ctx context.Context, tx querier, ids []int64, err error) ([]StoredEvent, error) {
	if err != nil {
		return nil, err
	}
	return eventsByID(ctx, tx, ids)
}

// leapfrog runs the intersection (intersectSQL) from top down for up to
// limit matches. Past budget seeks it goes on only while its seeks have
// passed at least intersectMinSkip ids each on average, and never past
// hardCap seeks. It returns the matches; when it stopped at either bound
// (stopped), every match above pos is among them, and paying tells
// whether its seeks were still passing intersectMinSkip ids each.
func leapfrog(ctx context.Context, tx querier, limit int, eqs []eqCond, top, budget, hardCap int64) (ids []int64, pos int64, stopped, paying bool, err error) {
	query, args := intersectSQL(limit, eqs, top, intersectFinal, budget, hardCap)
	rows, err := tx.QueryContext(ctx, query, append(args, budget, top, intersectMinSkip, hardCap)...)
	if err != nil {
		return nil, 0, false, false, classify(err, "search events")
	}
	defer rows.Close()
	var seeks int64
	for rows.Next() {
		var c, m, st int64
		if err := rows.Scan(&c, &m, &st); err != nil {
			return nil, 0, false, false, classify(err, "search events")
		}
		seeks = max(seeks, st)
		if m == 1 && len(ids) < limit {
			ids = append(ids, c)
		}
		if (st >= budget && top-c < st*intersectMinSkip) || st >= hardCap {
			pos, stopped, paying = c-m, true, top-c >= st*intersectMinSkip
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, false, false, classify(err, "search events")
	}
	if leapfrogHook != nil {
		leapfrogHook(seeks, stopped)
	}
	return ids, pos, stopped, paying, nil
}

// intersectStepBudget and intersectMinSkip bound the leapfrog: past
// intersectStepBudget seeks (about 4 µs each) it goes on only while its
// seeks have passed at least intersectMinSkip ids each on average (the
// planner's walk reads every id of one index, about 1.3 µs each);
// otherwise the search continues with plainQuery. So ids that alternate
// one by one cost about what they cost before the leapfrog, plus the
// budget, and matches in runs cost a seek per run.
var (
	intersectStepBudget int64 = 4096
	intersectMinSkip    int64 = 8
	// intersectCapDiv: the leapfrog seeks at most the fewest-entries
	// condition's count over this (at least intersectStepBudget) before
	// the walk of that condition finishes the search.
	intersectCapDiv int64 = 4
)

// intersectFinal reads the matches and the row the leapfrog stopped at
// past its budget (see intersectStepBudget) or at its cap, if it did.
const intersectFinal = `SELECT c, m, s FROM lf WHERE t=0 AND (m=1 OR (s>=? AND ?-c<s*?) OR s>=?) ORDER BY c DESC, m DESC`

func intersectStart(q *eventQuery) int64 {
	if q.before > 0 {
		return q.before - 1
	}
	return math.MaxInt64
}

// intersectSQL renders the leapfrog (see searchIntersect, leapfrog) from
// top, the highest row id it may return, for up to limit matches, going
// on past budget seeks only while they pass intersectMinSkip ids each and
// never past hardCap, followed by final, which reads lf; final's
// arguments follow the returned ones.
func intersectSQL(limit int, eqs []eqCond, top int64, final string, budget, hardCap int64) (string, []any) {
	cand := top
	k := len(eqs)
	var seek strings.Builder
	args := []any{cand}
	seek.WriteString("CASE i")
	for j, c := range eqs {
		fmt.Fprintf(&seek, " WHEN %d THEN (SELECT id FROM events INDEXED BY %s WHERE %s=? AND id<=c-m ORDER BY id DESC LIMIT 1)", j, c.idx, c.col)
		args = append(args, c.val)
	}
	seek.WriteString(" END")
	args = append(args, limit, budget, top, intersectMinSkip, hardCap)
	a2 := "(CASE WHEN m=1 OR x<c-m THEN 1 ELSE a+1 END)"
	return fmt.Sprintf(`WITH RECURSIVE
 lf(t, c, x, i, a, m, n, s) AS (
  SELECT 0, ?, NULL, 0, 0, 0, 0, 0
  UNION ALL
  SELECT 1, c, %[2]s, i, a, m, n, s+1 FROM lf WHERE t=0 AND n<? AND (s<? OR ?-c>=s*?) AND s<? AND c-m>0
  UNION ALL
  SELECT 0, x, NULL, (i+1)%%%[1]d, %[3]s, %[3]s=%[1]d, n+(%[3]s=%[1]d), s FROM lf WHERE t=1 AND x IS NOT NULL
 )
`, k, seek.String(), a2) + final, args
}

func queryEvents(ctx context.Context, tx querier, query string, args []any, capHint int) ([]StoredEvent, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, classify(err, "search events")
	}
	return scanEvents(rows, capHint)
}

// searchTimed reads the row id ranges the zone map allows for the time
// bound, newest first, until the page is full. With other filters it reads
// their indexes inside those ids (searchEqTimed).
func searchTimed(ctx context.Context, tx querier, q *eventQuery) ([]StoredEvent, error) {
	ranges, err := timeRanges(ctx, tx, q.since, q.until, q.before)
	if err != nil || len(ranges) == 0 {
		return nil, err
	}
	if eqs := q.allEqs(); len(eqs) > 0 {
		return searchEqTimed(ctx, tx, q, eqs, ranges[len(ranges)-1].lo, ranges[0].hi)
	}
	var out []StoredEvent
	for _, r := range ranges {
		need := q.limit - len(out)
		if need <= 0 {
			break
		}
		page, err := queryEvents(ctx, tx, `SELECT `+eventCols+` FROM events NOT INDEXED`+condOrdered(q, []string{"id BETWEEN ? AND ?"})+
			` ORDER BY id DESC LIMIT ?`, argsOrdered(q, []any{r.lo, r.hi}, need), need)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
	}
	return out, nil
}

// eqTryEntries is how many of the first condition's newest index entries
// a time-bounded search with several filters walks before it counts the
// conditions to choose the one to walk (searchEqTimed).
var eqTryEntries int64 = 4096

// searchEqTimed answers equality filters inside the row ids [lo, hi] of a
// time bound. It walks the first condition's newest eqTryEntries entries
// (matches are often dense: the page fills at once); if that does not
// fill the page, the rest of the range is read from the condition with
// the fewest entries there (pickEq, eqQuery).
func searchEqTimed(ctx context.Context, tx querier, q *eventQuery, eqs []eqCond, lo, hi int64) ([]StoredEvent, error) {
	between := func(a, b int64) ([]string, []any) { return []string{"e.id BETWEEN ? AND ?"}, []any{a, b} }
	if len(eqs) == 1 {
		x, xa := between(lo, hi)
		return eqQuery(ctx, tx, q, eqs, 0, x, xa)
	}
	if q.before > 0 {
		hi = min(hi, q.before-1)
	}
	if hi < lo {
		return nil, nil
	}
	c := eqs[0]
	var edge int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM events INDEXED BY `+c.idx+` WHERE `+c.col+`=? AND id BETWEEN ? AND ?
 ORDER BY id DESC LIMIT 1 OFFSET ?`, c.val, lo, hi, eqTryEntries-1).Scan(&edge)
	if errors.Is(err, sql.ErrNoRows) {
		// Fewer entries than that in the whole range: walk them.
		x, xa := between(lo, hi)
		return eqQuery(ctx, tx, q, eqs, 0, x, xa)
	}
	if err != nil {
		return nil, classify(err, "search events")
	}
	x, xa := between(edge, hi)
	out, err := eqQuery(ctx, tx, q, eqs, 0, x, xa)
	if err != nil || len(out) >= q.limit || edge <= lo || q.budget.stopped {
		// Stopped at the budget: its cursor is inside [edge, hi].
		return out, err
	}
	pick, _, err := pickEq(ctx, tx, eqs, lo, edge-1, pickCountTimed)
	if err != nil {
		return nil, err
	}
	rest := *q
	rest.limit = q.limit - len(out)
	x, xa = between(lo, edge-1)
	more, err := eqQuery(ctx, tx, &rest, eqs, pick, x, xa)
	if err != nil {
		return nil, err
	}
	return append(out, more...), nil
}

// condOrdered renders q's shared conditions, then extra, then the time and
// cursor bounds; argsOrdered lists the arguments in the same order and
// appends tail.
func condOrdered(q *eventQuery, extra []string) string {
	w := append(append([]string(nil), q.where...), extra...)
	if q.timed {
		// Unary + keeps the planner off events_received: a time bound
		// always comes with zone-map row id bounds, and reading the
		// receipt index would sort every match in the window by id.
		w = append(w, "+received>=?", "+received<?")
	}
	if q.before > 0 {
		w = append(w, "id<?")
	}
	if len(w) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(w, " AND ")
}

func argsOrdered(q *eventQuery, xargs []any, tail ...any) []any {
	a := make([]any, 0, len(q.args)+len(xargs)+4+len(tail))
	a = append(a, q.args...)
	a = append(a, xargs...)
	if q.timed {
		a = append(a, q.since, q.until)
	}
	if q.before > 0 {
		a = append(a, q.before)
	}
	return append(a, tail...)
}

// searchCIDR answers a remote prefix search. See SearchEvents for cost.
// Both paths run under the request's budget (R12-3 residual): past it the
// page is partial, and every event with row id at or above the cursor
// was examined.
func searchCIDR(ctx context.Context, tx querier, q *eventQuery) ([]StoredEvent, error) {
	var tbLo, tbHi int64 // the time bound's zone-map row ids (timed only)
	if q.timed {
		ranges, err := timeRanges(ctx, tx, q.since, q.until, q.before)
		if err != nil || len(ranges) == 0 {
			return nil, err
		}
		tbLo, tbHi = ranges[len(ranges)-1].lo, ranges[0].hi
	}
	ips, err := distinctRemotes(ctx, tx, q.lo, q.hi, cidrDistinctMax+1)
	if err != nil {
		return nil, err
	}
	if len(ips) <= cidrDistinctMax {
		if len(q.where) == 0 && !q.timed {
			return cidrNewest(ctx, tx, q, ips)
		}
		return cidrMerge(ctx, tx, q, ips, tbLo, tbHi)
	}
	return cidrWide(ctx, tx, q, tbLo, tbHi)
}

// cidrNewest answers a CIDR search with no other filter over few
// distinct addresses: every index entry of an address in the range is a
// match, so each address's newest limit entries (above the page's floor so
// far) are read in one bounded statement, at most cidrDistinctMax x limit
// entries in all.
func cidrNewest(ctx context.Context, tx querier, q *eventQuery, ips [][]byte) ([]StoredEvent, error) {
	top := topIDs{n: q.limit}
	stmt, err := tx.PrepareContext(ctx, `SELECT id FROM events INDEXED BY events_remote`+condOrdered(q, []string{"remote_ip=?", "id>?"})+` ORDER BY id DESC LIMIT ?`)
	if err != nil {
		return nil, classify(err, "search events")
	}
	defer stmt.Close()
	for _, ip := range ips {
		rows, err := stmt.QueryContext(ctx, argsOrdered(q, []any{ip, top.floor()}, q.limit)...)
		if err != nil {
			return nil, classify(err, "search events")
		}
		ids, err := scanIDs(rows)
		if err != nil {
			return nil, err
		}
		top.add(ids...)
	}
	q.budget.spend(int64(len(ips)) * (int64(q.limit) + intersectSeekCost))
	top.trim()
	return eventsByID(ctx, tx, top.ids)
}

// cidrStream is one address of cidrMerge: every entry of its index with
// row id at or above pos has been examined (done: all of them).
type cidrStream struct {
	ip    []byte
	pos   int64
	chunk int64
	done  bool
}

// cidrMergeHook, set only by tests, sees each chunk cidrMerge reads.
var cidrMergeHook func(ip []byte, before, floor int64)

// cidrMerge reads the newest matches of a CIDR search over few distinct
// addresses. It merges the addresses' (remote_ip, id) indexes newest
// first, a bounded chunk of one address at a time (always the address
// whose unread entries are newest): the chunk's bounds come from the
// index alone (cidrChunk), then its rows are read and the other filters
// and the time bound checked on them. The page is complete once it holds the limit's
// newest matches above every unread entry. Every chunk is charged to the
// request's budget; once it is spent, and after every address was read
// once (so the cursor moves), the search stops with the cursor at the
// newest unread entry of any address.
func cidrMerge(ctx context.Context, tx querier, q *eventQuery, ips [][]byte, tbLo, tbHi int64) ([]StoredEvent, error) {
	if len(ips) == 0 {
		return nil, nil
	}
	top := q.before
	if top <= 0 {
		top = math.MaxInt64
	}
	// The time bound's zone-map row ids narrow the walk in Go, so every
	// statement has exactly one id range (two made the planner pick the
	// zone map's and filter the other per entry).
	var below int64 // row ids at or below this are outside the time bound
	if q.timed {
		top = min(top, tbHi+1)
		below = tbLo - 1
	}
	first := max(cidrChunkFirst, 1)
	// The addresses advance in step (the newest unread first), so when the
	// budget stops the search each is at most one chunk below the cursor,
	// and the next request reads that again: chunks stay small enough that
	// one per address is a quarter of the budget at most.
	chunkMax := max(first, min(eqChunkMax, searchEntryBudget/(4*int64(len(ips)))))
	st := make([]cidrStream, len(ips))
	for i, ip := range ips {
		st[i] = cidrStream{ip: ip, pos: top, chunk: first}
	}
	var found []StoredEvent   // the newest matches, at most 2 x limit
	floorOf := func() int64 { // the lowest row id that can still enter the page (0: any)
		if len(found) < q.limit {
			return 0
		}
		sortEventsDesc(found)
		found = found[:q.limit]
		return found[q.limit-1].RowID
	}
	frontier := func() (int64, int) {
		var p int64
		at := -1
		for i := range st {
			if !st[i].done && st[i].pos > p {
				p, at = st[i].pos, i
			}
		}
		return p, at
	}
	// Two statements, prepared once for the request (their text does not
	// change between chunks): the chunk's bounds from the index alone,
	// then its rows, where the other filters and the time bound are
	// checked. fl (0: none) keeps rows that can no longer enter the page
	// out of both; floor (0: none) is the chunk's lowest row id.
	cntStmt, err := tx.PrepareContext(ctx, `SELECT count(*), min(id) FROM (SELECT e.id FROM events AS e INDEXED BY events_remote WHERE e.remote_ip=? AND e.id<? AND e.id>?`+
		` ORDER BY e.id DESC LIMIT ?)`)
	if err != nil {
		return nil, classify(err, "search events")
	}
	defer cntStmt.Close()
	rowStmt, err := tx.PrepareContext(ctx, `SELECT `+eventCols+` FROM events AS e INDEXED BY events_remote`+
		condOrdered(q, []string{"remote_ip=?", "id<?", "id>=?"})+` ORDER BY id DESC LIMIT ?`)
	if err != nil {
		return nil, classify(err, "search events")
	}
	defer rowStmt.Close()
	for {
		p, i := frontier()
		if i < 0 {
			break // every address read
		}
		fl := floorOf()
		if fl > 0 && p <= fl+1 {
			break // nothing unread can enter the page
		}
		c := &st[i]
		var n int64
		var low sql.NullInt64
		lowest := max(fl, below) // row ids at or below cannot match
		if err := cntStmt.QueryRowContext(ctx, c.ip, c.pos, lowest, c.chunk).Scan(&n, &low); err != nil {
			return nil, classify(err, "search events")
		}
		floor := low.Int64
		if n < c.chunk {
			floor = 0 // fewer remain: the walk reads them all
		}
		if cidrMergeHook != nil {
			cidrMergeHook(c.ip, c.pos, floor)
		}
		if n > 0 {
			rows, err := rowStmt.QueryContext(ctx, argsOrdered(q, []any{c.ip, c.pos, max(floor, lowest+1)}, q.limit)...)
			if err != nil {
				return nil, classify(err, "search events")
			}
			got, err := scanEvents(rows, q.limit)
			if err != nil {
				return nil, err
			}
			found = append(found, got...)
			if len(found) >= 2*q.limit {
				floorOf()
			}
		}
		if floor == 0 {
			c.done = true
		} else {
			c.pos = floor
			c.chunk = min(c.chunk*4, chunkMax)
		}
		if q.budget.spend(n + 2*intersectSeekCost) {
			continue
		}
		if np, at := frontier(); at >= 0 && np < top {
			// Spent, and the cursor moved: stop at the newest unread
			// entry. Matches below it are dropped (the next request
			// returns them in order).
			q.budget.stop(np)
			kept := found[:0]
			for _, e := range found {
				if e.RowID >= np {
					kept = append(kept, e)
				}
			}
			found = kept
			break
		}
	}
	floorOf()
	sortEventsDesc(found)
	return found[:min(len(found), q.limit)], nil
}

// sortEventsDesc sorts events newest first (row id descending).
func sortEventsDesc(evs []StoredEvent) {
	slices.SortFunc(evs, func(a, b StoredEvent) int { return cmp.Compare(b.RowID, a.RowID) })
}

// cidrWide reads the newest matches of a CIDR search over many distinct
// addresses: the newest cidrWindow row ids (of the time bound's blocks,
// if any) first; then, when the range holds at most cidrIndexMax entries,
// the rest from events_remote (one bounded read and sort); otherwise
// further row id windows, each charged to the request's budget, until the
// page is full or the budget is spent (partial, the cursor at the lowest
// row id scanned).
func cidrWide(ctx context.Context, tx querier, q *eventQuery, tbLo, tbHi int64) ([]StoredEvent, error) {
	upper := q.before
	switch {
	case q.timed && (upper == 0 || tbHi < upper):
		upper = tbHi + 1
	case upper == 0:
		var maxID sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT max(id) FROM events`).Scan(&maxID); err != nil {
			return nil, classify(err, "search events")
		}
		upper = maxID.Int64 + 1
	}
	lowest := int64(1)
	if q.timed {
		lowest = max(tbLo, 1)
	}
	if upper <= lowest {
		return nil, nil
	}
	rng, rargs := []string{"remote_ip BETWEEN ? AND ?"}, []any{q.lo, q.hi}
	window := func(lo, hi int64, need int) ([]StoredEvent, error) {
		w := append(rng[:len(rng):len(rng)], "id>=?", "id<?")
		a := append(rargs[:len(rargs):len(rargs)], lo, hi)
		return queryEvents(ctx, tx, `SELECT `+eventCols+` FROM events NOT INDEXED`+condOrdered(q, w)+` ORDER BY id DESC LIMIT ?`,
			argsOrdered(q, a, need), need)
	}
	floor := max(upper-cidrWindow, lowest)
	out, err := window(floor, upper, q.limit)
	q.budget.spend(upper - floor)
	if err != nil || len(out) >= q.limit || floor <= lowest {
		return out, err
	}
	// The rest of the range from its index, when that is one bounded read.
	var entries int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM events INDEXED BY events_remote WHERE remote_ip BETWEEN ? AND ? LIMIT ?)`,
		q.lo, q.hi, cidrIndexMax+1).Scan(&entries); err != nil {
		return nil, classify(err, "search events")
	}
	q.budget.spend(entries)
	if entries <= cidrIndexMax {
		need := q.limit - len(out)
		old := append(rng[:len(rng):len(rng)], "id>=?", "id<?")
		oargs := append(rargs[:len(rargs):len(rargs)], lowest, floor)
		ids, err := queryIDs(ctx, tx, `SELECT id FROM events INDEXED BY events_remote`+condOrdered(q, old)+` ORDER BY id DESC LIMIT ?`,
			argsOrdered(q, oargs, need))
		if err != nil {
			return nil, err
		}
		rest, err := eventsByID(ctx, tx, ids)
		if err != nil {
			return nil, err
		}
		return append(out, rest...), nil
	}
	for {
		if !q.budget.spend(0) {
			q.budget.stop(floor)
			return out, nil
		}
		lo := max(floor-cidrWindow, lowest)
		more, err := window(lo, floor, q.limit-len(out))
		if err != nil {
			return nil, err
		}
		q.budget.spend(floor - lo)
		out = append(out, more...)
		floor = lo
		if len(out) >= q.limit || floor <= lowest {
			return out, nil
		}
	}
}

// distinctRemotes lists up to n distinct stored remote_ip keys in [lo, hi]
// in key order, one index seek each.
func distinctRemotes(ctx context.Context, tx querier, lo, hi []byte, n int) ([][]byte, error) {
	rows, err := tx.QueryContext(ctx, `WITH RECURSIVE ips(ip) AS (
 SELECT (SELECT min(remote_ip) FROM events WHERE remote_ip>=?1 AND remote_ip<=?2)
 UNION ALL
 SELECT (SELECT min(remote_ip) FROM events WHERE remote_ip>ips.ip AND remote_ip<=?2) FROM ips WHERE ips.ip IS NOT NULL
 LIMIT ?3)
SELECT ip FROM ips WHERE ip IS NOT NULL`, lo, hi, n)
	if err != nil {
		return nil, classify(err, "search events")
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var ip []byte
		if err := rows.Scan(&ip); err != nil {
			return nil, classify(err, "search events")
		}
		out = append(out, ip)
	}
	return out, classify(rows.Err(), "search events")
}

func queryIDs(ctx context.Context, tx querier, query string, args []any) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, classify(err, "search events")
	}
	return scanIDs(rows)
}

// scanIDs reads one int64 column and closes rows.
func scanIDs(rows *sql.Rows) ([]int64, error) {
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, classify(err, "search events")
		}
		out = append(out, id)
	}
	return out, classify(rows.Err(), "search events")
}

// eventsByID reads the events with these ids, newest first (len(ids) is
// at most MaxEventPage).
func eventsByID(ctx context.Context, tx querier, ids []int64) ([]StoredEvent, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ph := strings.Repeat(",?", len(ids))[1:]
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	return queryEvents(ctx, tx, `SELECT `+eventCols+` FROM events WHERE id IN (`+ph+`) ORDER BY id DESC`, args, len(ids))
}
