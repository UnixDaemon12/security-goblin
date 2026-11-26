package engine

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// ---- size-based retention ----

// kickSpace asks the space loop for a check now (non-blocking).
func (e *Engine) kickSpace() {
	if e.space == nil {
		return
	}
	select {
	case e.spaceKick <- struct{}{}:
	default:
	}
}

// spaceLoop runs store size-based retention every SpaceEvery, whenever
// a commit hits store.ErrFull, and whenever the store signals that a commit
// left the used size at or above the high watermark (spaceWaker: the
// backstop for a check that came late or under-read the growth). Only a run that freed space (deleted events
// or lowered the used size) wakes a writer waiting to retry a full commit;
// otherwise the writer waits its RetryEvery (v8 SE-1: a run that freed
// nothing used to wake it at once, and the retry, refused again, kicked
// another run: a busy loop that stopped ingest for good).
func (e *Engine) spaceLoop(ctx context.Context) {
	defer e.spaceWG.Done()
	t := time.NewTicker(e.cfg.SpaceEvery)
	defer t.Stop()
	var last store.SpaceOutcome
	var lastFloorWarn time.Time
	var wake <-chan struct{} // nil (never ready) without a spaceWaker
	if w, ok := e.space.(spaceWaker); ok {
		wake = w.SpaceWake()
	}
	for {
		trigger := "interval"
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.spaceKick:
			trigger = "full"
		case <-wake:
			trigger = "high_mark"
		}
		rctx, cancel := context.WithTimeout(ctx, spaceTimeout)
		res, err := e.space.ReclaimSpace(rctx)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				e.log.Warn("engine: size-based retention failed", "class", errClass(err), "deleted", res.EventsDeleted)
			}
		} else if res.EventsDeleted > 0 || res.EvidenceReleased > 0 || (res.Outcome != last && res.Outcome != store.SpaceBusy && res.Outcome != store.SpaceBelowHigh) {
			// Logged when it deleted or released something or the outcome
			// changed, so a store stuck on protected evidence does not log
			// every minute.
			e.log.Info("engine: size-based retention", "outcome", string(res.Outcome), "deleted", res.EventsDeleted,
				"protected", res.Protected, "bytes_before", res.BytesBefore, "bytes_after", res.BytesAfter,
				"freed_bytes", res.FreedBytes, "evidence_released", res.EvidenceReleased, "evidence_phase", res.EvidencePhase,
				"forced", res.Forced, "early", res.Early, "growth_bytes_per_s", res.GrowthBytesPerSec, "batches", res.Batches,
				"max_batch", res.MaxBatch, "trigger", trigger)
		}
		if err == nil && res.FloorWarn {
			if now := e.elapsed(); lastFloorWarn.IsZero() || now.Before(lastFloorWarn) || now.Sub(lastFloorWarn) >= floorWarnEvery {
				lastFloorWarn = now
				e.logFloorWarn(res)
			}
		}
		if res.Outcome != store.SpaceBusy {
			last = res.Outcome
		}
		if freedSpace(res) {
			select {
			case e.spaceFreed <- struct{}{}:
			default:
			}
		}
	}
}

// floorWarnEvery bounds the recent-floor warning: at most one per interval
// while the floor does not fit its share of the cap (the store audits it
// at most once per hour, "retention.size.floor").
const floorWarnEvery = 10 * time.Minute

// logFloorWarn warns that the events of the recent floor take more than
// their share of the size cap (v10 G2): the cap is too small for the
// ingest rate, and size retention shortened the floor.
func (e *Engine) logFloorWarn(res store.SpaceResult) {
	e.log.Warn("engine: recent events exceed their share of the size cap; the cap is too small for the ingest rate",
		"floor_s", int64(res.Floor/time.Second), "full_floor_s", int64(store.SpaceRecentFloor/time.Second),
		"min_floor_s", int64(store.SpaceMinRecentFloor/time.Second), "floor_events", res.FloorEvents,
		"floor_bytes", res.FloorBytes, "bytes_per_event", res.BytesPerEvent, "floor_share_pct", res.FloorSharePct,
		"max_bytes", res.MaxBytes)
}

// freedSpace reports whether a size-retention run made room: it deleted
// events or the used size went down.
func freedSpace(res store.SpaceResult) bool {
	return res.EventsDeleted > 0 || res.BytesAfter < res.BytesBefore
}

// ---- counters kept durable while storage is full ----

// keepCounters moves counter deltas into the pending set (merged by source).
func (e *Engine) keepCounters(cs []store.SourceCounter) {
	if len(cs) == 0 {
		return
	}
	e.pmu.Lock()
	defer e.pmu.Unlock()
	for i := range cs {
		c := e.pendingCtr[cs[i].Source]
		if c == nil {
			c = &store.SourceCounter{Source: cs[i].Source}
			e.pendingCtr[cs[i].Source] = c
		}
		addCounter(c, &cs[i])
	}
}

// foldIntakePending folds intake counts into the pending set from the
// writer side: while the writer retries a full commit the owner is blocked
// on the hand-off and cannot fold. Counts of sources no longer configured
// are discarded and counted, exactly as the owner's fold does.
func (e *Engine) foldIntakePending() {
	known := e.chains.Load().bySource
	folded := map[string]*store.SourceCounter{}
	e.prunedCounters.Add(e.counters.fold(func(id string) *store.SourceCounter {
		if _, ok := known[id]; !ok {
			return nil
		}
		c := folded[id]
		if c == nil {
			c = &store.SourceCounter{Source: id}
			folded[id] = c
		}
		return c
	}))
	if len(folded) == 0 {
		return
	}
	cs := make([]store.SourceCounter, 0, len(folded))
	e.mu.Lock()
	for id, c := range folded {
		cs = append(cs, *c)
		w := e.wtotals[id]
		if w == nil {
			w = &store.SourceCounter{Source: id}
			e.wtotals[id] = w
		}
		addCounter(w, c)
	}
	e.mu.Unlock()
	e.keepCounters(cs)
}

// commitPendingCounters commits the pending set counter-only, in chunks of
// store.MaxBatchCounters. Committed and uncertain chunks leave the set (an
// uncertain one is counted as discarded: counters are not idempotent);
// on any other error the rest stays pending for the next attempt.
func (e *Engine) commitPendingCounters(parent context.Context) {
	e.pmu.Lock()
	if len(e.pendingCtr) == 0 {
		e.pmu.Unlock()
		return
	}
	ids := make([]string, 0, len(e.pendingCtr))
	for id := range e.pendingCtr {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	cs := make([]store.SourceCounter, len(ids))
	for i, id := range ids {
		cs[i] = *e.pendingCtr[id]
	}
	clear(e.pendingCtr)
	e.pmu.Unlock()

	full := e.full.Load()
	for len(cs) > 0 {
		n := min(len(cs), store.MaxBatchCounters)
		chunk := cs[:n]
		ctx, cancel := context.WithTimeout(parent, commitTimeout)
		_, err := e.st.ApplyBatch(ctx, store.Batch{Counters: chunk})
		cancel()
		var sum uint64
		for i := range chunk {
			sum += counterSum(&chunk[i])
		}
		switch {
		case err == nil:
			if full {
				e.countersWhileFull.Add(sum)
			}
		case errors.Is(err, store.ErrUncertain):
			e.mu.Lock()
			e.s.uncertainCounters += sum
			e.mu.Unlock()
		case errors.Is(err, store.ErrInvalid):
			e.rejectedCounters.Add(sum) // refused on its own merits; retrying cannot help
		default:
			e.keepCounters(cs)
			return
		}
		cs = cs[n:]
	}
}

// finalCounters is the writer's last act at Stop: fold what intake counted
// after the owner's final fold and commit everything pending, counter-only,
// with a short deadline of its own (Stop's may have passed). What still
// fails is counted in Status.CountersDiscarded.
func (e *Engine) finalCounters() {
	e.foldIntakePending()
	ctx, cancel := context.WithTimeout(context.Background(), finalCounterTimeout)
	defer cancel()
	e.commitPendingCounters(ctx)
	e.pmu.Lock()
	var left uint64
	for _, c := range e.pendingCtr {
		left += counterSum(c)
	}
	clear(e.pendingCtr)
	e.pmu.Unlock()
	if left > 0 {
		e.lostCounters.Add(left)
		e.log.Warn("engine: intake counts could not be stored at stop", "count", left)
	}
}

// ---- backpressure ----

// Backpressure hysteresis: the state turns degraded (ReasonBackpressure)
// when the queue is at least bpEnterPct full (records or bytes) or intake
// dropped a record since the last sample; it clears only after
// bpClearSamples consecutive samples with the queue at most bpClearPct full
// (records and bytes) and no new drops. IntakeDroppedRecent covers the last
// BackpressureWindow samples. Rule capacity uses the same hysteresis on the
// rules' summed Dropped (ReasonRuleCapacity), and rule failure on rule
// panics plus invalid rule findings (ReasonRuleFailure).
const (
	bpEnterPct         = 90
	bpClearPct         = 50
	bpClearSamples     = 30
	BackpressureWindow = 60 // samples (seconds at the default interval)
)

type bpState struct {
	ring   [BackpressureWindow + 1]uint64 // dropped totals, one per sample
	n      int                            // samples taken
	last   uint64
	quiet  int
	active bool
}

// step takes one sample of a cumulative drop total. busy and calm describe
// the queue (always false and true for rule capacity). It returns whether
// the condition is active and the drops within the last BackpressureWindow
// samples.
func (b *bpState) step(dropped uint64, busy, calm bool) (bool, uint64) {
	newDrops := dropped - b.last
	if b.n == 0 {
		newDrops = dropped
	}
	b.last = dropped
	b.ring[b.n%len(b.ring)] = dropped
	b.n++
	oldest := uint64(0)
	if b.n > BackpressureWindow {
		oldest = b.ring[(b.n-1-BackpressureWindow)%len(b.ring)]
	}
	switch {
	case busy || newDrops > 0:
		b.active, b.quiet = true, 0
	case b.active && calm:
		if b.quiet++; b.quiet >= bpClearSamples {
			b.active, b.quiet = false, 0
		}
	case b.active:
		b.quiet = 0
	}
	return b.active, dropped - oldest
}

// sampleBackpressure takes one sample and publishes the result.
func (e *Engine) sampleBackpressure() {
	depth, capq := len(e.queue), cap(e.queue)
	qb, capb := max(e.queueBytes.Load(), 0), e.cfg.QueueBytes
	busy := depth*100 >= capq*bpEnterPct || qb*100 >= capb*bpEnterPct
	calm := depth*100 <= capq*bpClearPct && qb*100 <= capb*bpClearPct
	dropped := e.counters.dropped.Load()
	ruleDropped := e.ruleDropped.Load()
	ruleFail := e.ruleFailures.Load()
	e.bpMu.Lock()
	active, recent := e.bp.step(dropped, busy, calm)
	ruleActive, _ := e.rp.step(ruleDropped, false, true)
	failActive, _ := e.rf.step(ruleFail, false, true)
	e.bpMu.Unlock()
	e.mu.Lock()
	e.s.Backpressure = active
	e.s.IntakeDroppedRecent = recent
	e.s.RuleCapacity = ruleActive
	e.s.RuleFailure = failActive
	e.mu.Unlock()
}
