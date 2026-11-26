package store

import (
	"crypto/sha256"
	"sync"
	"time"
)

// Evidence removed by size-based retention (v6 RS-2).
//
// Size-based retention may delete events younger than detect.MaxWindow
// (tier 2) and events whose finding is still waiting in the engine (a batch
// retried while storage is full). A later finding citing such an event used
// to be refused as a whole. Now ApplyBatch accepts it: the references whose
// event was deleted by size retention are counted (findings.pruned_evidence,
// incidents.pruned_evidence) and the surviving references are linked.
//
// Which identities size retention deleted is kept in memory, in a bounded
// FIFO (prunedRefCap entries, oldest forgotten first; retention deletes
// oldest first, so the newest deletions, which pending findings are most
// likely to cite, are the ones kept). It is not persisted: findings waiting
// in the engine do not survive a restart either, and warm-up replays only
// stored events.
//
// A reference to an event that is neither stored nor remembered (deleted
// so long ago that its identity left the FIFO, or never stored) is
// counted the same way when the finding has at least one reference that
// is stored or remembered (v9 ER-4: such findings were refused whole and
// the engine quarantined them, so High detections were lost under a
// sustained flood at the cap). A finding none of whose references is
// stored or remembered is refused. References come only from the engine,
// which cites events it observed; the store cannot tell a forgotten
// deletion from a reference to an event that never existed, so such a
// gap is counted, never linked.
//
// Not guaranteed: identities are kept as 128-bit hashes; a collision
// would let a reference to a never-stored event count as pruned
// (probability negligible at this size).

// prunedRefCap bounds the remembered identities (about 40 bytes each).
const prunedRefCap = 1 << 17

type refKey [16]byte

func refKeyOf(source, id string) refKey {
	h := sha256.New()
	h.Write([]byte(source))
	h.Write([]byte{0})
	h.Write([]byte(id))
	var k refKey
	copy(k[:], h.Sum(nil))
	return k
}

type prunedSet struct {
	mu   sync.Mutex
	m    map[refKey]struct{}
	ring []refKey
	head int
}

func (p *prunedSet) add(keys []refKey) {
	if len(keys) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = make(map[refKey]struct{})
	}
	for _, k := range keys {
		if _, ok := p.m[k]; ok {
			continue
		}
		if len(p.ring) < prunedRefCap {
			p.ring = append(p.ring, k)
		} else {
			delete(p.m, p.ring[p.head])
			p.ring[p.head] = k
			p.head = (p.head + 1) % prunedRefCap
		}
		p.m[k] = struct{}{}
	}
}

func (p *prunedSet) has(k refKey) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.m[k]
	return ok
}

// Commit marks: size-based retention measures an event's age from when it
// was committed, not from its receipt time, so events that waited in the
// engine (a batch retried while storage is full) are not deleted the moment
// they commit. A mark (t, id) records that every event with row id <= id was
// committed at or before t (row ids are AUTOINCREMENT, assigned in commit
// order by the single writer). Marks are sampled at most every markEvery;
// the ring spans well over spaceRecentFloor. Events committed before Open
// (row id <= the baseline) are judged by receipt time alone: no finding
// waiting in this process can cite them except those derived from stored
// events.
const (
	markSlots = 64
	markEvery = spaceRecentFloor / 16
)

type commitMark struct {
	at int64 // Unix nanoseconds
	id int64
}

type commitMarks struct {
	mu       sync.Mutex
	baseline int64 // max event row id at Open
	ring     [markSlots]commitMark
	n        int        // marks written
	latest   commitMark // the newest commit, sampled or not
	// lateMin is the lowest receipt time of the events committed since
	// the last takeLate (lateSet false: none). Size retention uses it to
	// learn that events landed behind its protected-prefix skip (v7).
	lateMin int64
	lateSet bool

	// scan is size retention's scan state (space.go). It is guarded by
	// SQLite.spaceMu, not mu: only a ReclaimSpace run reads or writes it.
	scan spaceScan
}

// noteBatch records a committed batch: note(at, id), and the lowest
// receipt time (Unix nanoseconds) of its events for takeLate.
func (c *commitMarks) noteBatch(at time.Time, id, minRecv int64) {
	c.mu.Lock()
	if !c.lateSet || minRecv < c.lateMin {
		c.lateMin, c.lateSet = minRecv, true
	}
	c.mu.Unlock()
	c.note(at, id)
}

// noteLate records that events received at minRecv (Unix nanoseconds) or
// later may have stopped being evidence (released by the per-incident
// evidence budget), so size retention's skip moves back over them like
// over a late commit.
func (c *commitMarks) noteLate(minRecv int64) {
	c.mu.Lock()
	if !c.lateSet || minRecv < c.lateMin {
		c.lateMin, c.lateSet = minRecv, true
	}
	c.mu.Unlock()
}

// note records a commit at time at whose highest event row id is id.
func (c *commitMarks) note(at time.Time, id int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := at.UnixNano()
	if id <= c.latest.id {
		return
	}
	prev := c.latest
	c.latest = commitMark{at: t, id: id}
	if prev.id == 0 {
		return
	}
	// The previous commit becomes a sampled mark when it ended a burst (a
	// gap of markEvery before this commit) or markEvery has passed since
	// the last sampled mark, so the ring keeps the end of every burst and
	// spans markSlots*markEvery under steady ingest.
	if c.n > 0 {
		last := c.ring[(c.n-1)%markSlots]
		if prev.id <= last.id || (t-prev.at < int64(markEvery) && prev.at-last.at < int64(markEvery)) {
			return
		}
	}
	c.ring[c.n%markSlots] = prev
	c.n++
}

// capAt returns the highest row id known to have been committed at or
// before t.
func (c *commitMarks) capAt(t time.Time) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	cut := t.UnixNano()
	best := c.baseline
	if c.latest.at <= cut && c.latest.id > best {
		best = c.latest.id
	}
	for i := 0; i < min(c.n, markSlots); i++ {
		if m := c.ring[i]; m.at <= cut && m.id > best {
			best = m.id
		}
	}
	return best
}

// takeLate returns the lowest receipt time of the events committed since
// the previous call (ok false: none) and starts a new interval.
func (c *commitMarks) takeLate() (minRecv int64, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	minRecv, ok = c.lateMin, c.lateSet
	c.lateMin, c.lateSet = 0, false
	return minRecv, ok
}

// committedSince estimates how many events were committed after t: the
// newest row id minus the highest row id known committed at or before t
// (an over-estimate by at most one mark interval; row ids are assigned in
// commit order).
func (c *commitMarks) committedSince(t time.Time) int64 {
	cut := c.capAt(t)
	c.mu.Lock()
	latest := c.latest.id
	c.mu.Unlock()
	return max(latest-cut, 0)
}
