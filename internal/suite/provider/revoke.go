package provider

import (
	"time"
)

// Revoke tombstones a pair record on this tool (6.6): its pair ID, every
// key it has had and the time, written durably before anything answers
// "revoked". A tombstoned pair ID is never active again; its keys may
// pair again under a new pair ID, with the 3.7 warning. pair is the pair
// ID's 26-character form.
func (p *Provider) Revoke(pair string) error {
	st := p.state()
	now := st.lock()
	defer st.mu.Unlock()
	r := st.findPair(pair)
	if r == nil {
		return ErrNoPair
	}
	if r.state == stateRevoked {
		return nil
	}
	return st.tombstone(r, now, "admin")
}

// tombstone revokes a record and saves; on a failed save nothing changed
// and nothing is audited. first are records queued, after the write,
// before the tombstone's own.
func (st *state) tombstone(r *record, now time.Time, by string, first ...Event) error {
	was, wasEnded := r.state, r.ended
	r.state, r.ended = stateRevoked, now
	st.gen++
	if err := st.save(); err != nil {
		r.state, r.ended = was, wasEnded
		st.gen--
		return err
	}
	for _, e := range first {
		st.audit(e)
	}
	st.audit(Event{Kind: KindRevoked, Pair: shortPair(r.pair), Fingerprint: r.consumer.ID().Grouped(), Name: r.name, Reason: by})
	return nil
}

// sweepRecords ends what the clock ended for records: awaiting first use
// past its 30 minutes is tombstoned (3.7); an active pair with no accepted
// request for 90 days turns dormant (6.4); an old key of this tool past
// its 30 days is dropped, and a record whose consumer never moved off it
// needs re-pairing (6.5). Each change is written; one that cannot be
// written is undone and tried again at the next look.
func (st *state) sweepRecords(now time.Time) {
	for _, r := range st.sortedRecords() {
		switch {
		case r.state == stateAwaiting && !now.Before(r.allowed.Add(st.lim.FirstUse)):
			if st.tombstone(r, now, "first-use") == nil {
				st.audit(Event{Kind: KindFirstUseExpired, Pair: shortPair(r.pair), Name: r.name, NeedsYou: NeedsFirstUse})
			}
		case r.state == stateActive && !now.Before(r.lastSeen.Add(st.lim.Dormant)):
			r.state = stateDormant
			st.gen++
			if err := st.save(); err != nil {
				r.state = stateActive
				st.gen--
				continue
			}
			st.audit(Event{Kind: KindDormant, Pair: shortPair(r.pair), Name: r.name, NeedsYou: NeedsDormant})
		}
	}
	st.sweepOld(now)
}

// sweepOld drops this tool's old keys that are past their time, or, for a
// rotated key, that no record still uses; a record that never followed a
// dropped rotated key needs re-pairing. A record naming an old key this
// tool does not keep at all is treated the same way.
func (st *state) sweepOld(now time.Time) {
	st.sweepOrphans(now)
	for i := 0; i < len(st.old); i++ {
		o := st.old[i]
		id := o.id.ID()
		inUse := false
		for _, r := range st.records {
			if r.hasOld && r.providerOld.Equal(id) {
				inUse = true
			}
		}
		expired := !now.Before(o.until)
		if !expired && (inUse || o.why != whyRotated) {
			continue
		}
		before := map[*record]record{}
		var moved []*record
		for _, r := range st.records {
			if r.hasOld && r.providerOld.Equal(id) {
				before[r] = *r
				if r.state != stateRevoked && r.state != stateReplaced && o.why == whyRotated {
					r.state, r.ended = stateRePair, now
					moved = append(moved, r)
				}
				r.hasOld, r.attached = false, nil
			}
		}
		st.old = append(st.old[:i:i], st.old[i+1:]...)
		gen := st.gen
		if len(moved) > 0 {
			st.gen++
		}
		if err := st.save(); err != nil {
			for r, b := range before {
				*r = b
			}
			st.old = append(st.old[:i:i], append([]*oldKey{o}, st.old[i:]...)...)
			st.gen = gen
			return
		}
		o.id.Erase()
		i--
		for _, r := range moved {
			st.audit(Event{Kind: KindRePair, Pair: shortPair(r.pair), Name: r.name, NeedsYou: NeedsRePair})
		}
	}
}

// sweepOrphans ends the rotation of records whose old key this tool does
// not keep (never written so by this code; fail closed if it happens):
// live ones need re-pairing.
func (st *state) sweepOrphans(now time.Time) {
	orphan := func(r *record) bool {
		if !r.hasOld {
			return false
		}
		for _, o := range st.old {
			if o.id.ID().Equal(r.providerOld) {
				return false
			}
		}
		return true
	}
	found := false
	for _, r := range st.records {
		found = found || orphan(r)
	}
	if !found {
		return
	}
	before := map[*record]record{}
	var moved []*record
	for _, r := range st.sortedRecords() {
		if !orphan(r) {
			continue
		}
		before[r] = *r
		if r.state != stateRevoked && r.state != stateReplaced {
			r.state, r.ended = stateRePair, now
			moved = append(moved, r)
		}
		r.hasOld, r.attached = false, nil
	}
	st.gen++
	if err := st.save(); err != nil {
		for r, b := range before {
			*r = b
		}
		st.gen--
		return
	}
	for _, r := range moved {
		st.audit(Event{Kind: KindRePair, Pair: shortPair(r.pair), Name: r.name, NeedsYou: NeedsRePair})
	}
}
