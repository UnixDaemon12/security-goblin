package engine

import (
	"sync"
	"sync/atomic"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
)

// refSet is a bounded set of event references, safe for concurrent use.
// When full, the oldest reference is forgotten first. Forgetting only means
// a later finding that cites it is refused by the store and retried item by
// item; nothing is lost silently.
type refSet struct {
	mu    sync.Mutex
	m     map[detect.EventRef]struct{}
	ring  []detect.EventRef
	head  int
	count atomic.Int64
}

func newRefSet(capacity int) *refSet {
	return &refSet{m: make(map[detect.EventRef]struct{}), ring: make([]detect.EventRef, capacity)}
}

func (s *refSet) empty() bool { return s.count.Load() == 0 }

func (s *refSet) has(r detect.EventRef) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[r]
	return ok
}

func (s *refSet) add(r detect.EventRef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[r]; ok {
		return
	}
	if len(s.m) >= len(s.ring) {
		delete(s.m, s.ring[s.head])
	}
	s.ring[s.head] = r
	s.head = (s.head + 1) % len(s.ring)
	s.m[r] = struct{}{}
	s.count.Store(int64(len(s.m)))
}
