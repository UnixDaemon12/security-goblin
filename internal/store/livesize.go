package store

import (
	"context"
	"sync"
	"time"
)

// ---- live sizes for the status (v12, gate r9) ----
//
// MaintStatus used to report the used, file and WAL sizes measured by the
// last size-retention run, so between runs the status showed a size from
// minutes ago (r9: 909,950,976 bytes for 5 minutes while the file grew to
// the cap). MaintStatus now reads them again when the last reading is older
// than liveSizesEvery: one read transaction of three header PRAGMAs and a
// stat of the WAL file, bounded by liveSizesTimeout. Concurrent callers
// share one reading; a caller that finds a reading in progress gets the
// previous one.

const (
	liveSizesEvery   = 2 * time.Second
	liveSizesTimeout = 250 * time.Millisecond
)

type liveSizes struct {
	mu sync.Mutex
	at time.Time // wall time of the last attempt
}

// refreshLiveSizes updates the sizes in the maintenance snapshot when the
// last reading is stale (see above). Best effort: on error the previous
// reading stays.
func (s *SQLite) refreshLiveSizes() {
	if s.closed.Load() || !s.live.mu.TryLock() {
		return
	}
	defer s.live.mu.Unlock()
	if !s.live.at.IsZero() && time.Since(s.live.at) < liveSizesEvery {
		return
	}
	s.live.at = time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), liveSizesTimeout)
	defer cancel()
	z, err := s.sizesNow(ctx)
	if err != nil {
		return
	}
	wal := s.walBytes()
	at := s.now()
	s.msMu.Lock()
	s.ms.SpaceUsedBytes, s.ms.SpaceFileBytes, s.ms.SpaceWALBytes, s.ms.SpaceSizesAt = z.used, z.file, wal, at
	s.msMu.Unlock()
}

// ---- growth-based early start (v12 G4) ----
//
// A run that starts at the high watermark must free space faster than
// ingest refills it before the used size reaches the cap. Between the high
// watermark and the cap there may be little time (r9: about 107 MB, about
// 60 s at 3.6k events/s), and the engine checks only every SpaceEvery. So
// each check measures the growth since the previous one, and a run starts
// below the high watermark when the used size would pass it within the
// next check interval plus the last run's duration. The run then deletes
// down to the low watermark as usual; this is when the run starts, not
// how far it goes, and it is not a policy value: it moves the run that the
// next check would start (too late) to this one.

// v20 (Linux gate r13): a check measured growth from the previous check's
// size, taken before that check's run deleted, so after every run that
// deleted the rate under-read by what the run freed (r13: 408,714 B/s
// against about 1.75 MB/s); the next run then started late, and a delayed
// tick let the store reach the cap. Now a run that acted rebases the
// sample on its own end (time and used size after deleting), and the
// rate used is the larger of the last two windows, so one low window (a
// pause in ingest, a window cut short) cannot hide a fast store. The
// high-watermark backstop (space.go: noteSpaceUsed) covers what is left:
// a tick that comes late.

// growthMinSpan is the shortest interval a growth rate is measured over;
// checks closer together (a run kicked by a refused batch) reuse the last
// rate.
const growthMinSpan = 5 * time.Second

// growthMaxHorizon bounds the look-ahead (interval plus run duration).
const growthMaxHorizon = 10 * time.Minute

// spaceGrowth is guarded by SQLite.spaceMu.
type spaceGrowth struct {
	seen     bool
	at, used int64 // the rate's base sample: Unix ns and used bytes (a check, or the end of a run that acted)
	checkAt  int64 // the previous check, Unix ns (the check interval)
	rate     int64 // bytes/s measured over the last window (0: not growing)
	prevRate int64 // bytes/s over the window before it
	interval time.Duration
	lastRun  time.Duration // the last run that acted, start to end
}

// margin records the sample (now, used) and returns the growth expected
// before the next check and run (at most maxMargin) and the rate it used:
// the larger of the last two windows' rates.
func (g *spaceGrowth) margin(now time.Time, used, maxMargin int64) (int64, int64) {
	ns := now.UnixNano()
	switch {
	case !g.seen || ns < g.at || ns < g.checkAt:
		*g = spaceGrowth{seen: true, at: ns, used: used, checkAt: ns, lastRun: g.lastRun}
		return 0, 0
	case ns-g.at >= int64(growthMinSpan):
		dt := ns - g.at
		r := int64(0)
		if used > g.used {
			r = int64(float64(used-g.used) / (float64(dt) / float64(time.Second)))
		}
		g.prevRate, g.rate = g.rate, r
		g.interval = time.Duration(ns - g.checkAt)
		g.at, g.used, g.checkAt = ns, used, ns
	}
	rate := max(g.rate, g.prevRate)
	if rate <= 0 || maxMargin <= 0 {
		return 0, rate
	}
	h := min(g.interval+g.lastRun, growthMaxHorizon)
	m := float64(rate) * h.Seconds()
	if m >= float64(maxMargin) {
		return maxMargin, rate
	}
	return int64(m), rate
}

// ran records the duration of a run that acted and rebases the growth
// sample on its end: end is when it ended and used the used size then
// (after its deletes). Without the rebase the next check measured growth
// from the size before the deletes.
func (g *spaceGrowth) ran(d time.Duration, end time.Time, used int64) {
	g.lastRun = min(max(d, 0), growthMaxHorizon)
	if ns := end.UnixNano(); g.seen && ns >= g.at && used >= 0 {
		g.at, g.used = ns, used
	}
}
