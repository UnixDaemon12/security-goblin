package provider

import (
	"crypto/sha256"
	"errors"
	"log/slog"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
)

// P2-3: a records write whose outcome is unknown (the pointer write
// reported store.ErrUncertain and the re-read that should settle it
// failed) leaves the database holding either the old or the new state. The
// caller restores its old in-memory state, which for a revoke would keep a
// pair usable that the database may already hold revoked. So the provider
// freezes instead: every suite request gets the unsigned 401 and every
// later write is refused, until a load reads the records back and memory
// follows the database. This is a safety guarantee, never configurable.

// ErrRecordsFrozen is what a change gets while the provider is frozen.
var ErrRecordsFrozen = errors.New("the pairing records may or may not hold the last change, so all suite access is refused until they read back; check the database's disk and the server log")

// KindRecordsUnsettled is the audit record of a freeze, once per freeze.
const KindRecordsUnsettled = "records-unsettled"

// NeedsUnsettled is its Needs you text.
const NeedsUnsettled = "A pairing change could not be confirmed on disk. All suite access is refused until the pairing records read back; nothing needs pairing again."

// resyncEvery bounds how often a frozen provider tries to read the
// records back: at most once per interval, from the next call that takes
// the lock.
const resyncEvery = 5 * time.Second

// unsettled reports a Records error whose outcome is unknown.
func unsettled(err error) bool {
	var u interface{ Unsettled() bool }
	return errors.As(err, &u) && u.Unsettled()
}

// RecordsFrozen reports whether the provider is frozen after an unsettled
// write. It tries to read the records back first (at most once per
// resyncEvery), so a status page shows the state after that try.
func (p *Provider) RecordsFrozen() bool {
	st := p.state()
	if !st.frozen.Load() {
		return false
	}
	st.lock()
	st.mu.Unlock()
	return st.frozen.Load()
}

// freezeAll puts the provider in the frozen state, with the lock held. It
// closes the window so no pairing is under way, and logs and audits once.
func (st *state) freezeAll(now time.Time) {
	if st.frozen.Swap(true) {
		return
	}
	st.resyncAt = now.Add(resyncEvery)
	st.closeWindow(now, "frozen")
	slog.Default().Warn("suite pairing frozen: a records write could not be confirmed; all suite access is refused until the records read back")
	st.audit(Event{Kind: KindRecordsUnsettled, NeedsYou: NeedsUnsettled})
}

// resync tries, with the lock held and at most once per resyncEvery, to
// load the records and replace memory with them. It stays frozen when the
// records do not read back, are absent (it never makes a new key over
// records it lost sight of) or do not decode.
//
// R12-2: the records read back may not hold the change the unsettled
// write tried to make. resync compares them with the intent kept at the
// freeze and never lets a change that removes access revert silently: a
// pair the intent had revoked, frozen, replaced, needing re-pairing or
// dormant, that the database holds in a less strict state, is put back in
// the intended state and written again before the freeze lifts. If that
// write fails the provider stays frozen (every suite request refused) and
// tries again at the next look. Every lifted freeze is audited as
// KindResync with its outcome (ResyncLanded, ResyncReapplied or
// ResyncNotLanded), and a Needs you when the admin should know or act.
func (st *state) resync(now time.Time) {
	if !st.frozen.Load() || now.Before(st.resyncAt) {
		return
	}
	st.resyncAt = now.Add(resyncEvery)
	plain, err := st.cfg.Store.Load()
	if err != nil || plain == nil {
		return
	}
	fresh := &state{cfg: st.cfg, records: map[kit.PairID]*record{}}
	if err := fresh.decode(plain); err != nil {
		fresh.id.Erase()
		for _, o := range fresh.old {
			o.id.Erase()
		}
		return
	}
	in := st.intent
	if in == nil {
		in = &intent{} // never left nil by save; compare against nothing
	}
	outcome, needs := ResyncLanded, ""
	if sha256.Sum256(plain) != in.sum {
		tightened, lost := in.reconcile(fresh, now)
		switch {
		case tightened > 0 || in.reapplied:
			outcome, needs = ResyncReapplied, NeedsResyncReapplied
		default:
			outcome = ResyncNotLanded
		}
		if lost {
			needs = NeedsResyncLost
		}
		if in.hasIdentity && !fresh.id.ID().Equal(in.identity) {
			needs = NeedsResyncKey
		}
		if tightened > 0 {
			fresh.gen++
		}
	}
	st.id.Erase()
	for _, o := range st.old {
		o.id.Erase()
	}
	st.id, st.old, st.gen, st.records = fresh.id, fresh.old, fresh.gen, fresh.records
	for k, pe := range st.pending {
		pe.wakeAll()
		delete(st.pending, k)
	}
	if outcome == ResyncReapplied && in.pendingWrite {
		in.reapplied = true
		if err := st.write(); err != nil {
			// Still frozen: memory holds the database's records with the
			// access removals put back, and no suite request is served.
			if !in.stuckSent {
				in.stuckSent = true
				slog.Default().Warn("suite pairing stays frozen: a change that removes access did not reach the records and could not be written again; retrying")
				st.audit(Event{Kind: KindResync, Reason: ResyncNotLanded, NeedsYou: NeedsResyncStuck})
			}
			return
		}
	}
	st.intent = nil
	st.frozen.Store(false)
	slog.Default().Info("suite pairing unfrozen: the records read back and memory follows them", "outcome", outcome)
	st.audit(Event{Kind: KindResync, Reason: outcome, NeedsYou: needs})
}

// Resync outcomes, the KindResync record's Reason.
const (
	ResyncLanded    = "landed"     // the database holds the change the unsettled write tried to make
	ResyncReapplied = "reapplied"  // it did not, and the access it removed was removed again and written
	ResyncNotLanded = "not_landed" // it did not and nothing was written again (or that write failed: still frozen)
)

// KindResync is the audit record of a lifted freeze, and of a re-apply
// that could not be written (still frozen).
const KindResync = "resync"

// Needs you texts of a resync.
const (
	NeedsResyncReapplied = "A pairing change that removes access did not reach the disk the first time; it was written again when the pairing records read back. Check the database's disk."
	NeedsResyncStuck     = "A pairing change that removes access did not reach the disk and could not be written again yet. All suite access stays refused until it is; check the database's disk."
	NeedsResyncLost      = "A pairing change did not reach the disk and was not kept: the pairing records read back without it. Repeat the change on this page."
	NeedsResyncKey       = "A change of this tool's pairing key did not reach the disk, so the earlier key is back in use. Pairings it ended stay ended. Repeat Disconnect all or Rotate identity on this page."
)

// intent is what an unsettled write tried to make the records hold, kept
// while frozen. It holds no secret: a digest, a key ID and pair states.
type intent struct {
	sum          [32]byte // SHA-256 of the plaintext handed to Save
	identity     kit.KeyID
	hasIdentity  bool
	records      map[kit.PairID]intended
	pendingWrite bool // reconcile changed the records read back: write them
	reapplied    bool // a re-apply was written, or tried, during this freeze
	stuckSent    bool // the failed re-apply was audited
}

type intended struct {
	state      string
	ended      time.Time
	replacedBy kit.KeyID
}

// captureIntent records memory as the unsettled write left it, before the
// caller puts its old state back.
func (st *state) captureIntent() *intent {
	in := &intent{sum: st.tried, identity: st.id.ID(), hasIdentity: true, records: make(map[kit.PairID]intended, len(st.records))}
	for p, r := range st.records {
		in.records[p] = intended{state: r.state, ended: r.ended, replacedBy: r.replacedBy}
	}
	return in
}

// strictness orders pair states by how much access they remove.
func strictness(s string) int {
	switch s {
	case stateRevoked:
		return 3
	case stateFrozen, stateReplaced, stateRePair, stateHeld:
		return 2
	case stateDormant:
		return 1
	}
	return 0
}

// reconcile puts back, in the records read back, every access removal the
// intent holds that they do not. It reports how many it put back and
// whether some other intended change (one that granted or restored
// access, or a new pair) was lost: those are not made again, since the
// database's state is the stricter one.
func (in *intent) reconcile(fresh *state, now time.Time) (tightened int, lost bool) {
	in.pendingWrite = false
	for p, want := range in.records {
		r := fresh.records[p]
		if r == nil {
			lost = true
			continue
		}
		if r.state == want.state {
			continue
		}
		if strictness(want.state) <= strictness(r.state) {
			lost = true
			continue
		}
		r.state, r.ended = want.state, want.ended
		if r.ended.IsZero() {
			r.ended = now
		}
		if want.state == stateReplaced {
			r.replacedBy = want.replacedBy
		}
		tightened++
	}
	in.pendingWrite = tightened > 0
	return tightened, lost
}
