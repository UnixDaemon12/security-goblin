package provider

import (
	"sync"
	"time"
)

// Auditor receives the audit records of docs/pairing.md section 9, one by
// one, in order. The wiring lane writes them to the journal and raises
// Needs you for an event whose NeedsYou is set. Audit is called from one
// goroutine at a time, never on a request's path and never with the
// provider's lock held, so a slow journal shows in no answer's timing
// (3.2, 4.2, 4.3). It may call the Provider, but not FlushAudit, and must
// not panic. A record reaches it after the change it describes was
// written (6.7); records still queued when the process dies are lost.
type Auditor interface {
	Audit(Event)
}

// maxQueued is how many audit records wait for the Auditor at most.
// Without the code or a paired key a client can queue about one record
// per window; beyond the cap records are counted, never waited for, and
// one KindAuditDropped record says how many were lost.
const maxQueued = 4096

// auditQueue hands audit records to the Auditor from a goroutine of its
// own, started when records arrive and gone when the queue is empty.
type auditQueue struct {
	a       Auditor
	now     func() time.Time
	mu      sync.Mutex
	idle    *sync.Cond
	events  []Event
	dropped int
	running bool
}

func newAuditQueue(a Auditor, now func() time.Time) *auditQueue {
	q := &auditQueue{a: a, now: now}
	q.idle = sync.NewCond(&q.mu)
	return q
}

// push queues a record and never waits. A record with no Kind is the
// same work with nothing to deliver (warnFailure's twin while no window
// is open); the queue drops it.
func (q *auditQueue) push(e Event) {
	q.mu.Lock()
	if len(q.events) >= maxQueued {
		q.dropped++
	} else {
		q.events = append(q.events, e)
	}
	if !q.running {
		q.running = true
		go q.drain()
	}
	q.mu.Unlock()
}

func (q *auditQueue) drain() {
	for {
		q.mu.Lock()
		evs := q.events
		q.events = nil
		if len(evs) == 0 && q.dropped > 0 {
			evs = []Event{{Kind: KindAuditDropped, At: q.now().UTC(), Overflow: q.dropped}}
			q.dropped = 0
		}
		if len(evs) == 0 {
			q.running = false
			q.idle.Broadcast()
			q.mu.Unlock()
			return
		}
		q.mu.Unlock()
		for _, e := range evs {
			if e.Kind != "" {
				q.a.Audit(e)
			}
		}
	}
}

// flush waits until every record queued so far was delivered.
func (q *auditQueue) flush() {
	q.mu.Lock()
	for q.running {
		q.idle.Wait()
	}
	q.mu.Unlock()
}

// Event is one audit record. It holds no secret: no code, key, nonce,
// word or record content. Name is the other tool's self-declared name,
// which the kit already held to 64 bytes of printable text (no control or
// bidi character); a page escapes it like any remote text.
type Event struct {
	Kind        string    // one of the Kind constants
	At          time.Time // when, in UTC
	Pair        string    // the pair ID's short form (8 characters), when there is one
	Fingerprint string    // the consumer key's fingerprint, grouped by four
	Name        string    // the consumer's self-declared name, when known
	Addr        string    // the client address, when it matters
	Reason      string    // a fixed reason word
	NeedsYou    string    // the Needs you text this raises, or ""
	Counts      []AddrCount
	Overflow    int            // addresses beyond Counts; for audit-dropped, the records lost
	Accepted    int            // pair-day: accepted signed requests
	RefusedBy   map[string]int // pair-day: refused ones, by reason code (or status)
}

// AddrCount is how many pre-trust requests one address had refused while
// a window was open, written once when it closes (section 9).
type AddrCount struct {
	Addr    string
	Refused int
}

// Event kinds.
const (
	KindWindowOpen      = "window-open"
	KindWindowClose     = "window-close"
	KindProvenStart     = "proven-start"
	KindFinish          = "finish"
	KindFinishFailed    = "finish-failed"
	KindStartFailed     = "start-failed"
	KindPreTrustRefused = "pretrust-refused"
	KindAllow           = "allow"
	KindDeny            = "deny"
	KindWordsMismatch   = "words-mismatch"
	KindTripwire        = "tripwire"
	KindStartCap        = "start-cap"
	KindFirstUseExpired = "first-use-expired"
	KindConfirmed       = "confirmed"
	KindRotationIn      = "rotation-received"
	KindRotationIgnored = "rotation-ignored"
	KindRotationClash   = "rotation-conflict"
	KindOverlapEnded    = "overlap-ended"
	KindProviderRotated = "provider-rotated"
	KindRevokeIn        = "revoke-received"
	KindRevoked         = "revoked"
	KindDisconnectAll   = "disconnect-all"
	KindFrozen          = "frozen"
	KindRolledBack      = "rolled-back"
	KindDormant         = "dormant"
	KindAddress         = "address-refused"
	KindRePair          = "needs-re-pairing"
	KindReplaced        = "replaced"
	KindForeignRotation = "key-change-not-made"
	KindPairDay         = "pair-day"
	KindAuditDropped    = "audit-dropped"
	KindRestoreHeld     = "restore-held"
)

// Needs you texts (fixed; the spec's wording). Where a sentence names the
// other tool, the page puts Event.Name in front of it.
const (
	NeedsStartCap     = "The pairing code was used more times than expected. The window is closed."
	NeedsWords        = "The words did not match. Someone may have the code. If you already confirmed this on the other tool, remove it there too."
	NeedsTwice        = "The pairing code was used twice, by two different keys. The window is closed."
	NeedsFailure      = "A pairing request failed. If you did not try to pair, someone else may be trying."
	NeedsFirstUse     = "never confirmed the pairing, so it was removed."
	NeedsForeign      = "revoked the pairing with a key it had replaced. If it did not replace that key itself, that key was stolen."
	NeedsPeerBack     = "seems to have been restored from a backup. Its pairing is frozen; pair again to clear it."
	NeedsSelfBack     = "This tool seems to have been restored from a backup. Every pairing is frozen; repeat any revocation made after the backup, then pair again."
	NeedsDormant      = "has not called for 90 days, so its pairing is suspended."
	NeedsAddress      = "called from an address outside its list."
	NeedsRePair       = "did not move to this tool's new key in time; pair again."
	NeedsRotationLost = "sent a key change that does not verify; it was ignored."
	NeedsConflict     = "sent two different key changes; the pairing is frozen."
	NeedsRestored     = "This tool's database was restored from a backup, so every pairing is held. Revoke any pairing that was revoked or disconnected after the backup; confirm each of the others with aegis pair resume, or pair it again."
)
