package engine

import (
	"sync"
	"sync/atomic"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/intake"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// MaxCounterSources bounds the per-source intake counter map. Counts for
// further source ids are added to an overflow counter shown in Status.
const MaxCounterSources = 4096

type srcAtomic struct {
	refused, oversize, dropped, malformed atomic.Uint64
}

// intakeCounters implements intake.Counter with atomic per-source counters.
// The engine owner folds (and zeroes) them into store.SourceCounter deltas at
// every batch.
type intakeCounters struct {
	mu           sync.RWMutex
	m            map[string]*srcAtomic
	overflow     atomic.Uint64 // counts for sources beyond MaxCounterSources or with invalid ids
	unattributed atomic.Uint64 // counts with source "" (peer not attributable to any source)
	dropped      atomic.Uint64 // every CountDropped since start, live (never folded or reset)
	deferred     atomic.Uint64 // every CountDeferred since start, live (a delay, not a loss; no store counter)
}

var _ intake.Counter = (*intakeCounters)(nil)

func newIntakeCounters() *intakeCounters { return &intakeCounters{m: make(map[string]*srcAtomic)} }

// Count is safe for concurrent use and never blocks for long.
func (c *intakeCounters) Count(source string, kind intake.CountKind) {
	switch kind {
	case intake.CountDropped:
		c.dropped.Add(1)
	case intake.CountDeferred:
		// A record the listener kept and will offer again: shown live in
		// Status.IntakeDeferred, never folded into store counters (it is
		// not a loss and the store has no column for it).
		c.deferred.Add(1)
		return
	}
	if source == "" {
		c.unattributed.Add(1)
		return
	}
	// The increment happens under the lock (shared), so prune (exclusive)
	// never deletes an entry while a count is being added to it.
	c.mu.RLock()
	if s := c.m[source]; s != nil {
		c.add(s, kind)
		c.mu.RUnlock()
		return
	}
	c.mu.RUnlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.m[source]
	if s == nil {
		if len(c.m) >= MaxCounterSources || !event.ValidID(source) {
			c.overflow.Add(1)
			return
		}
		s = &srcAtomic{}
		c.m[source] = s
	}
	c.add(s, kind)
}

func (c *intakeCounters) add(s *srcAtomic, kind intake.CountKind) {
	switch kind {
	case intake.CountRefused:
		s.refused.Add(1)
	case intake.CountOversize:
		s.oversize.Add(1)
	case intake.CountDropped:
		s.dropped.Add(1)
	case intake.CountMalformedFrame:
		s.malformed.Add(1)
	default:
		c.overflow.Add(1)
	}
}

// fold moves the current counts into acc (keyed by source) and zeroes them.
// When acc returns nil (source not configured) the counts are discarded and
// their sum is returned, so a removed source cannot poison a batch.
func (c *intakeCounters) fold(acc func(id string) *store.SourceCounter) (discarded uint64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for id, s := range c.m {
		r, o, d, m := s.refused.Swap(0), s.oversize.Swap(0), s.dropped.Swap(0), s.malformed.Swap(0)
		if r|o|d|m == 0 {
			continue
		}
		sc := acc(id)
		if sc == nil {
			discarded += r + o + d + m
			continue
		}
		sc.Refused += r
		sc.Oversize += o
		sc.Dropped += d
		sc.Malformed += m
	}
	return discarded
}

// prune deletes the counters of sources for which keep reports false and
// returns the sum of the counts they still held (discarded, as fold would
// discard them).
func (c *intakeCounters) prune(keep func(id string) bool) (discarded uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, s := range c.m {
		if keep(id) {
			continue
		}
		discarded += s.refused.Swap(0) + s.oversize.Swap(0) + s.dropped.Swap(0) + s.malformed.Swap(0)
		delete(c.m, id)
	}
	return discarded
}

// size reports how many sources have counters.
func (c *intakeCounters) size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.m)
}
