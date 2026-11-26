package provider

import (
	"errors"
	"net/netip"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
)

// Outcomes of a pending request (3.9's status answers).
const (
	outcomePending   = "pending"
	outcomeAllowed   = "allowed"
	outcomeDenied    = "denied"
	outcomeCancelled = "cancelled"
)

// Reasons a pending request was cancelled (3.9), as reason codes.
const (
	reasonWords         = "wrong-words"
	reasonTwice         = "code-used-twice"
	reasonTooManyStarts = "too-many-starts"
)

// pending is a proven request waiting for Allow or Deny (3.7), keyed by
// the consumer's identity key ID.
type pending struct {
	consumer kit.PublicKey
	name     string
	software string
	version  string
	tls      kit.TLSIdentity
	bundles  []string   // requested
	addr     netip.Addr // the source address (section 5)
	viaProxy netip.Addr // an untrusted proxy that forwarded it, if any
	proven   int        // proven starts in its window when it finished
	provedAt time.Time
	until    time.Time // 10 minutes after proof or the window's end, whichever is later
	theirs   [3]string // the consumer's words: what the admin types here, never shown
	ours     [3]string // the provider's words: shown here
	strikes  int       // wrong entries of theirs
	held     int       // status requests held now (a newer one ends the older at once)
	outcome  string
	reason   string
	window   uint64        // the serial of the window it came from
	auth     string        // that window's authority: the address the consumer dialled
	pair     kit.PairID    // the new pair, once allowed
	wake     chan struct{} // closed when the outcome changes or a newer status arrives
}

// wakeAll ends any held status request at once.
func (pe *pending) wakeAll() {
	select {
	case <-pe.wake:
	default:
		close(pe.wake)
	}
	pe.wake = make(chan struct{})
}

// resolve sets a pending request's outcome and ends a held status.
func (st *state) resolve(pe *pending, outcome, reason string) {
	pe.outcome, pe.reason = outcome, reason
	pe.wakeAll()
}

// cancelWindow cancels every pending request still waiting from one
// window (a tripwire, the start cap or a words-mismatch cancel: 3.2, 3.6,
// 3.7); requests from other windows keep theirs.
func (st *state) cancelWindow(serial uint64, reason string) {
	for _, pe := range st.pending {
		if pe.window == serial && pe.outcome == outcomePending {
			st.resolve(pe, outcomeCancelled, reason)
		}
	}
}

// ErrNoPending: no pending request has that fingerprint or short ID.
var ErrNoPending = errors.New("no pending pairing request has that fingerprint")

// find is the pending request whose consumer key has the fingerprint, or
// the 8-character short ID when exactly one has it.
func (st *state) find(id string) (kit.KeyID, *pending) {
	var hit kit.KeyID
	var found *pending
	n := 0
	for k, pe := range st.pending {
		fp := k.Fingerprint()
		if fp == id || (len(id) == 8 && k.ShortID() == id) {
			hit, found = k, pe
			n++
		}
	}
	if n != 1 {
		return kit.KeyID{}, nil
	}
	return hit, found
}

// Deny ends a pending request at once (3.7); it is allowed under lockdown,
// because it only removes access. Deny of the last waiting request closes
// the window.
func (p *Provider) Deny(id string) error {
	st := p.state()
	now := st.lock()
	defer st.mu.Unlock()
	k, pe := st.find(id)
	if pe == nil || pe.outcome != outcomePending {
		return ErrNoPending
	}
	st.resolve(pe, outcomeDenied, "")
	st.audit(Event{Kind: KindDeny, Fingerprint: k.Grouped(), Name: pe.name})
	if !st.fromOpenWindow(pe) {
		return nil // a request left from an earlier window: the open one is not its
	}
	for _, o := range st.pending {
		if o.outcome == outcomePending && o.window == pe.window {
			return nil
		}
	}
	st.closeWindow(now, "deny")
	return nil
}

// fromOpenWindow reports a pending request that came from the window open
// now.
func (st *state) fromOpenWindow(pe *pending) bool { return st.win != nil && pe.window == st.win.serial }

// sweep ends what the clock ended: the window (its code erased), sessions
// past 10 s, pending requests past their lifetime, and records awaiting
// first use past theirs.
func (st *state) sweep(now time.Time) {
	if st.win != nil && !now.Before(st.win.expires) {
		st.closeWindow(now, "expired")
	}
	for h, s := range st.live {
		if now.Sub(s.created) >= st.lim.Session {
			s.eph.Erase()
			delete(st.live, h)
		}
	}
	for k, pe := range st.pending {
		if !now.Before(pe.until) {
			pe.wakeAll()
			delete(st.pending, k)
		}
	}
	st.sweepRecords(now)
}
