package rules

import "time"

// keyMap is the bounded key store shared by the rules that track keys taken
// from log content (accounts, addresses). It replaces "refuse every new key
// once the map is full", which let junk below every threshold blind a rule
// (review finding R4-DATA-01).
//
// Every key is "cold" (below every threshold of its rule) or "hot" (at or
// past a threshold: it has fired, or it qualifies to fire). Keys sit in two
// recency lists (least recently seen first): one for the whole map and one
// for the source that created the key. All operations are O(1) except
// makeRoom's fallback for protected hot keys, which scans the per-source
// buckets (bounded by the number of sources, which comes from configuration,
// not from log content).
//
// Admission when the map is full (the caller has already run its expiry
// sweep):
//
//  1. A source that holds at least its fair share (capacity/shareDiv keys)
//     recycles its own least recently seen cold key; if it has none, its own
//     least recently seen hot key when hot keys are evictable; otherwise the
//     new key is refused.
//  2. Any other source takes the least recently seen cold key of the whole
//     map; if there is none, the least recently seen hot key when hot keys
//     are evictable; otherwise the least recently seen hot key of the largest
//     source that holds at least its share; otherwise the new key is refused.
//
// So keys at or past a threshold are evicted last, one source cannot take
// the whole map from the others, and memory stays bounded by capacity.
// A refusal is counted in dropped (a blind spot); an eviction in evicted.
//
// Protected hot keys taken by the last fallback of rule 2 (hotEvictable
// false) are not dropped silently: with keepEvictedHot set (the rate
// limiters, whose hot keys hold events not yet reported) the evicted entry
// is kept in evictedHot until the caller drains it and reports it (v7
// DN-05). Rules that set lastSeen and window also count, in evictedActive,
// evictions of keys last seen inside the rule window: such a key's partial
// count is lost while it could still have reached the threshold, so a high
// rate means the rule is losing state it needs (v7 DN-06). insert (no time)
// never counts active evictions; rules use insertAt.
//
// Expiry (v12): rules that expire keys by time enable the expiry queue
// (enableExpiry). Every key then sits in a min-heap keyed by a recorded
// deadline that is never later than the earliest time the key could expire.
// It may be earlier: a key seen again keeps its old, earlier deadline until
// the queue reaches it, and is then queued again at its new deadline. An
// expiry pass (expireDue) visits only the keys whose recorded deadline has
// passed, in deadline order, and the rule's visitor applies the rule's own
// expiry test to each one, so expiry costs O(due log n) instead of a scan of
// the whole map, and removes exactly the keys the scan would have removed.
//
// Times that carry a monotonic clock reading compare by that reading when
// both sides have one and by the wall clock otherwise (Go's time package),
// and the two orders differ after a wall clock step. So deadlines are queued
// in two heaps, one per kind, each ordered the way the rule's own test
// compares it against a now with a monotonic reading; a now without one is
// compared with every monotonic deadline by the wall clock. touch re-queues
// a key at once (instead of lazily) when its new deadline is of the other
// kind or earlier than the recorded one by either reading.

// shareDiv sets the per-source fair share: a source holding capacity/shareDiv
// keys or more recycles its own keys first when the map is full. Documented
// default; it changes only who gets evicted, never the memory bound.
const shareDiv = 4

const (
	linkAll = 0 // whole-map recency list
	linkSrc = 1 // per-source recency list
)

type kmNode[K comparable, V any] struct {
	key  K
	val  V
	hot  bool
	src  *kmSource[K, V]
	link [2]struct{ prev, next *kmNode[K, V] }
	seq  uint64    // recency stamp: larger was seen (touched) later
	due  time.Time // recorded deadline (expiry queue); see enableExpiry
	qh   uint8     // heap holding the key: qWall or qMono
	qidx int       // index in that heap; -1 when not queued
	pidx int       // index in parked; -1 when not parked
}

const (
	qWall = 0 // deadlines without a monotonic clock reading
	qMono = 1 // deadlines with one
)

func hasMono(t time.Time) bool { return t != t.Round(0) }

type kmList[K comparable, V any] struct {
	head, tail *kmNode[K, V]
	w          int
}

func (l *kmList[K, V]) pushBack(n *kmNode[K, V]) {
	n.link[l.w].prev, n.link[l.w].next = l.tail, nil
	if l.tail != nil {
		l.tail.link[l.w].next = n
	} else {
		l.head = n
	}
	l.tail = n
}

func (l *kmList[K, V]) remove(n *kmNode[K, V]) {
	p, x := n.link[l.w].prev, n.link[l.w].next
	if p != nil {
		p.link[l.w].next = x
	} else {
		l.head = x
	}
	if x != nil {
		x.link[l.w].prev = p
	} else {
		l.tail = p
	}
	n.link[l.w].prev, n.link[l.w].next = nil, nil
}

type kmSource[K comparable, V any] struct {
	id        string
	n         int
	cold, hot kmList[K, V]
}

type keyMap[K comparable, V any] struct {
	capacity     int
	hotEvictable bool
	m            map[K]*kmNode[K, V]
	cold, hot    kmList[K, V]
	srcs         map[string]*kmSource[K, V]
	dropped      uint64 // new keys refused (blind spot)
	evicted      uint64 // keys evicted to admit a new one

	// evictedActive counts evictions of keys last seen within window of
	// the insertion time (lastSeen set by the rule; see insertAt).
	evictedActive uint64
	lastSeen      func(V) time.Time
	window        time.Duration
	// keepEvictedHot keeps evicted hot entries in evictedHot for the
	// caller to report (takeEvictedHot); at most one per insert.
	keepEvictedHot bool
	evictedHot     []kmEvicted[K, V]

	// Expiry queue (enableExpiry): q[qWall] and q[qMono] are min-heaps of
	// keys by recorded deadline; parked holds keys a visitor took out of
	// the queue for the caller to settle later (the rate limiters' due keys
	// with unreported events). Every key is queued or parked, never both.
	expiry   bool
	life     time.Duration     // a new key's deadline: insertion time + life
	deadline func(V) time.Time // lower bound on when a key can expire
	q        [2][]*kmNode[K, V]
	parked   []*kmNode[K, V]
	seq      uint64
	later    []*kmNode[K, V] // scratch for expireDue
	visits   uint64          // keys visited by expiry passes (cost, for tests)
	// slot is a key evicted by makeRoom that still holds its heap slot
	// until insertAt reuses or releases it (slotOf marks it for remove).
	slot, slotOf *kmNode[K, V]
}

// kmEvicted is a hot entry evicted to admit a new key.
type kmEvicted[K comparable, V any] struct {
	key K
	val V
}

func newKeyMap[K comparable, V any](capacity int, hotEvictable bool) keyMap[K, V] {
	return keyMap[K, V]{
		capacity: capacity, hotEvictable: hotEvictable,
		m: make(map[K]*kmNode[K, V]), cold: kmList[K, V]{w: linkAll}, hot: kmList[K, V]{w: linkAll},
		srcs: make(map[string]*kmSource[K, V]),
	}
}

// enableExpiry turns on the expiry queue. life must be at most the time from
// a key's insertion (once the rule has recorded the event that created it)
// to the earliest time the rule could expire it; deadline gives, from a
// key's state, a time before which the rule cannot expire it. touch uses it
// after every change of state.
func (km *keyMap[K, V]) enableExpiry(life time.Duration, deadline func(V) time.Time) {
	km.expiry, km.life, km.deadline = true, life, deadline
}

func (km *keyMap[K, V]) len() int { return len(km.m) }

func (km *keyMap[K, V]) full() bool { return len(km.m) >= km.capacity }

func (km *keyMap[K, V]) share() int { return max(1, km.capacity/shareDiv) }

func (km *keyMap[K, V]) get(k K) *kmNode[K, V] { return km.m[k] }

func (km *keyMap[K, V]) lists(n *kmNode[K, V]) (*kmList[K, V], *kmList[K, V]) {
	if n.hot {
		return &km.hot, &n.src.hot
	}
	return &km.cold, &n.src.cold
}

// touch marks n as most recently seen and sets its temperature.
func (km *keyMap[K, V]) touch(n *kmNode[K, V], hot bool) {
	a, s := km.lists(n)
	a.remove(n)
	s.remove(n)
	n.hot = hot
	a, s = km.lists(n)
	a.pushBack(n)
	s.pushBack(n)
	km.seq++
	n.seq = km.seq
	if km.expiry && n.qidx >= 0 {
		// Lazy when the new deadline is not earlier than the recorded one;
		// otherwise re-queue now. A monotonic deadline is compared by its
		// monotonic reading against a now that has one and by the wall
		// clock against one that does not, so it must not be earlier by
		// either.
		d := km.deadline(n.val)
		if hasMono(d) != hasMono(n.due) || d.Before(n.due) || d.Round(0).Before(n.due.Round(0)) {
			km.schedule(n, d)
		}
	}
}

// remove deletes n.
func (km *keyMap[K, V]) remove(n *kmNode[K, V]) {
	a, s := km.lists(n)
	a.remove(n)
	s.remove(n)
	delete(km.m, n.key)
	if km.slotOf == n {
		km.slotOf = nil // keeps its heap slot for insertAt (see evict)
	} else {
		km.unqueue(n)
	}
	km.unpark(n)
	n.src.n--
	if n.src.n == 0 {
		delete(km.srcs, n.src.id)
	}
	n.src = nil
}

// insert adds a new cold key k created by source src. When the map is full
// it makes room by the admission policy above; it returns nil (and counts
// dropped) when the key is refused. The caller runs its expiry sweep first.
func (km *keyMap[K, V]) insert(k K, src string, v V) *kmNode[K, V] {
	return km.insertAt(k, src, v, time.Time{})
}

// insertAt is insert at rule time now: an eviction of a key last seen
// within the rule window of now is counted in evictedActive.
func (km *keyMap[K, V]) insertAt(k K, src string, v V, now time.Time) *kmNode[K, V] {
	if km.full() && !km.makeRoom(src, now) {
		km.dropped++
		return nil
	}
	b := km.srcs[src]
	if b == nil {
		b = &kmSource[K, V]{id: src, cold: kmList[K, V]{w: linkSrc}, hot: kmList[K, V]{w: linkSrc}}
		km.srcs[src] = b
	}
	km.seq++
	n := &kmNode[K, V]{key: k, val: v, src: b, seq: km.seq, qidx: -1, pidx: -1}
	b.n++
	km.m[k] = n
	km.cold.pushBack(n)
	b.cold.pushBack(n)
	old := km.slot
	km.slot = nil
	if km.expiry {
		due := now.Add(km.life)
		if old != nil && old.qidx >= 0 && hasMono(due) == (old.qh == qMono) {
			// Take the evicted key's heap slot: one sift instead of a
			// removal and an insertion.
			h, i := old.qh, old.qidx
			old.qidx = -1
			n.due, n.qh, n.qidx = due, h, i
			km.q[h][i] = n
			km.qfix(h, i)
			return n
		}
		if old != nil {
			km.unqueue(old)
		}
		km.schedule(n, due)
	}
	return n
}

func (km *keyMap[K, V]) evict(n *kmNode[K, V], now time.Time) bool {
	if n == nil {
		return false
	}
	if km.lastSeen != nil && !now.IsZero() && now.Sub(km.lastSeen(n.val)) <= km.window {
		km.evictedActive++
	}
	if n.hot && km.keepEvictedHot {
		km.evictedHot = append(km.evictedHot, kmEvicted[K, V]{n.key, n.val})
	}
	// makeRoom runs only inside insertAt, which reuses or releases the
	// evicted key's heap slot.
	km.slotOf, km.slot = n, n
	km.remove(n)
	km.evicted++
	return true
}

// takeEvictedHot calls f for every hot entry evicted since the last call
// (only with keepEvictedHot) and forgets them.
func (km *keyMap[K, V]) takeEvictedHot(f func(K, V)) {
	for i := range km.evictedHot {
		f(km.evictedHot[i].key, km.evictedHot[i].val)
		km.evictedHot[i] = kmEvicted[K, V]{}
	}
	km.evictedHot = km.evictedHot[:0]
}

func (km *keyMap[K, V]) makeRoom(src string, now time.Time) bool {
	share := km.share()
	if b := km.srcs[src]; b != nil && b.n >= share {
		if km.evict(b.cold.head, now) {
			return true
		}
		return km.hotEvictable && km.evict(b.hot.head, now)
	}
	if km.evict(km.cold.head, now) {
		return true
	}
	if km.hotEvictable {
		return km.evict(km.hot.head, now)
	}
	// The largest source over its share; on a tie, the source whose id
	// sorts first (v12: deterministic, it was map order before).
	var big *kmSource[K, V]
	for _, b := range km.srcs {
		if b.n >= share && b.hot.head != nil && (big == nil || b.n > big.n || (b.n == big.n && b.id < big.id)) {
			big = b
		}
	}
	return big != nil && km.evict(big.hot.head, now)
}

// dropFuture removes every key for which future reports true (used when the
// rule clock is rebased) and returns how many were removed.
func (km *keyMap[K, V]) dropFuture(future func(V) bool) int {
	n := 0
	for _, x := range km.m {
		if future(x.val) {
			km.remove(x)
			n++
		}
	}
	return n
}

// schedule records due as n's deadline and queues n (taking it out of
// parked if it was there).
func (km *keyMap[K, V]) schedule(n *kmNode[K, V], due time.Time) {
	km.unpark(n)
	h := uint8(qWall)
	if hasMono(due) {
		h = qMono
	}
	if n.qidx >= 0 && n.qh != h {
		km.unqueue(n)
	}
	n.due = due
	if n.qidx >= 0 {
		km.qfix(h, n.qidx)
		return
	}
	n.qh = h
	n.qidx = len(km.q[h])
	km.q[h] = append(km.q[h], n)
	km.qup(h, n.qidx)
}

// park keeps n (already out of the queue) in parked for the caller.
func (km *keyMap[K, V]) park(n *kmNode[K, V]) {
	km.unqueue(n)
	if n.pidx < 0 {
		n.pidx = len(km.parked)
		km.parked = append(km.parked, n)
	}
}

func (km *keyMap[K, V]) unpark(n *kmNode[K, V]) {
	i := n.pidx
	if i < 0 {
		return
	}
	last := len(km.parked) - 1
	if i != last {
		km.parked[i] = km.parked[last]
		km.parked[i].pidx = i
	}
	km.parked[last] = nil
	km.parked = km.parked[:last]
	n.pidx = -1
}

// takeParked hands every parked key to f, unparked; f must queue, park or
// remove each one.
func (km *keyMap[K, V]) takeParked(f func(*kmNode[K, V])) {
	ps := km.parked
	km.parked = nil
	for _, n := range ps {
		n.pidx = -1
	}
	for i, n := range ps {
		ps[i] = nil
		f(n)
	}
	if km.parked == nil {
		km.parked = ps[:0]
	}
}

// expireDue visits every queued key whose recorded deadline is at or
// before now, in deadline order per heap, each at most once per call. The
// visitor applies the rule's expiry test: it removes or parks the key and
// returns false, or returns the key's next deadline (never later than the
// earliest time the key could expire) and true to queue it again.
//
// Monotonic deadlines are ordered by their monotonic reading, which is how
// they compare with a now that has one. A now without one compares them by
// the wall clock, whose order can differ after a wall clock step, so then
// every monotonic deadline is checked (a full pass over that heap; the
// engine's times all carry the reading or none do, so this is the rare
// mixed case).
func (km *keyMap[K, V]) expireDue(now time.Time, visit func(*kmNode[K, V]) (time.Time, bool)) {
	later := km.later[:0]
	settle := func(n *kmNode[K, V]) {
		km.visits++
		due, keep := visit(n)
		if !keep || n.src == nil {
			return
		}
		if due.After(now) {
			km.schedule(n, due)
		} else {
			n.due = due
			later = append(later, n)
		}
	}
	for h := range km.q {
		if h == qMono && !hasMono(now) {
			continue
		}
		for len(km.q[h]) > 0 && !km.q[h][0].due.After(now) {
			n := km.q[h][0]
			km.unqueue(n)
			settle(n)
		}
	}
	if !hasMono(now) && len(km.q[qMono]) > 0 {
		var due []*kmNode[K, V]
		for _, n := range km.q[qMono] {
			if !n.due.After(now) {
				due = append(due, n)
			}
		}
		for _, n := range due {
			if n.qidx >= 0 {
				km.unqueue(n)
				settle(n)
			}
		}
	}
	for i, n := range later {
		if n.src != nil && n.qidx < 0 && n.pidx < 0 {
			km.schedule(n, n.due)
		}
		later[i] = nil
	}
	km.later = later[:0]
}

// requeueAll records due(v) as every key's deadline and queues every key
// (used after a clock rebase, which can move deadlines earlier).
func (km *keyMap[K, V]) requeueAll(due func(V) time.Time) {
	for _, n := range km.parked {
		n.pidx = -1
	}
	clear(km.parked)
	km.parked = km.parked[:0]
	for h := range km.q {
		clear(km.q[h])
		km.q[h] = km.q[h][:0]
	}
	for _, n := range km.m {
		n.qidx = -1
		km.schedule(n, due(n.val))
	}
}

func (km *keyMap[K, V]) unqueue(n *kmNode[K, V]) {
	i := n.qidx
	if i < 0 {
		return
	}
	h := n.qh
	q := km.q[h]
	last := len(q) - 1
	if i != last {
		q[i] = q[last]
		q[i].qidx = i
	}
	q[last] = nil
	km.q[h] = q[:last]
	n.qidx = -1
	if i != last {
		km.qfix(h, i)
	}
}

func (km *keyMap[K, V]) qless(h uint8, i, j int) bool { return km.q[h][i].due.Before(km.q[h][j].due) }

func (km *keyMap[K, V]) qswap(h uint8, i, j int) {
	q := km.q[h]
	q[i], q[j] = q[j], q[i]
	q[i].qidx, q[j].qidx = i, j
}

func (km *keyMap[K, V]) qup(h uint8, i int) bool {
	moved := false
	for i > 0 {
		p := (i - 1) / 2
		if !km.qless(h, i, p) {
			break
		}
		km.qswap(h, i, p)
		i, moved = p, true
	}
	return moved
}

func (km *keyMap[K, V]) qdown(h uint8, i int) {
	n := len(km.q[h])
	for {
		l := 2*i + 1
		if l >= n {
			return
		}
		c := l
		if r := l + 1; r < n && km.qless(h, r, l) {
			c = r
		}
		if !km.qless(h, c, i) {
			return
		}
		km.qswap(h, i, c)
		i = c
	}
}

func (km *keyMap[K, V]) qfix(h uint8, i int) {
	if !km.qup(h, i) {
		km.qdown(h, i)
	}
}
