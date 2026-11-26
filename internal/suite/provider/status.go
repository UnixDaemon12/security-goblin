package provider

import (
	"net/http"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
)

// readSigned reads the one Homelab-Request header of a guarded call as the
// kit reads it: its fields, the method, the canonical target and the body
// it read. Anything else is not a signed request.
func readSigned(c *call, r *http.Request) (kit.Incoming, bool) {
	vals := r.Header.Values(kit.RequestHeader)
	if len(vals) != 1 || c.over {
		return kit.Incoming{}, false
	}
	target := c.path
	if c.query != "" {
		target += "?" + c.query
	}
	in, err := kit.ReadRequest(vals[0], r.Method, target, c.body)
	if err != nil {
		return kit.Incoming{}, false
	}
	return in, true
}

// seal writes a signed answer to in, signed by signer (the request's
// audience): a fresh x_resp, the body framed with its reason, padded and
// encrypted, then signed (6.3). For a record it carries the record's pair
// ID, epochs and this tool's generation, and the provider's rotation
// statement while the consumer has not moved to the new key (6.5).
func (st *state) seal(c *call, in *kit.Incoming, signer kit.Identity, status int, reason string, body []byte, rec *record, now time.Time) {
	a := kit.Answer{Status: status, Reason: reason, Body: body, Time: uint64(now.Unix())}
	if rec != nil {
		a.Pair, a.EpochC, a.EpochP, a.Generation = rec.pair[:], rec.epochC, rec.epochP, st.gen
		if rec.hasOld && len(rec.attached) > 0 {
			a.Attached = rec.attached
		}
	}
	st.sealAnswer(c, in, signer, a)
}

func (st *state) sealAnswer(c *call, in *kit.Incoming, signer kit.Identity, a kit.Answer) {
	if st.frozen.Load() {
		// A write in this request froze the provider: from then on every
		// suite request gets the unsigned 401, this one included.
		writeUnsigned(c.w)
		return
	}
	hdr, ct, err := kit.SealResponse(signer, &in.Request, a)
	if err != nil {
		writeUnsigned(c.w)
		return
	}
	writeSealed(c.w, hdr, a.Status, ct)
}

// paired reports a key ID that belongs, or belonged, to a record.
func (st *state) paired(k kit.KeyID) bool {
	for _, r := range st.records {
		if r.had(k) {
			return true
		}
	}
	return false
}

// serveStatus is status (3.9): signed with the pending key, an empty pair
// ID and both epochs 0. Until a valid pending signature it answers the
// unknown-path bytes (4.1 step 4); a non-empty pair ID, or a paired key
// with no pending entry, gets the unsigned 401 (6.2 check 3), and so does
// another audience (check 4). Then the time, the start-up floor and the
// nonce (checks 5 to 7) as signed answers. A pending request is held up
// to 25 s, and a newer status from the same key ends the held one at once
// with pending; one whose request ends during the hold gets the outcome
// it had then. The answers are signed and bound, with generation 0.
func (st *state) serveStatus(c *call, r *http.Request) {
	if !c.guarded() {
		writeUnsigned(c.w)
		return
	}
	now, ok := st.lockServe()
	locked := true
	defer func() {
		if locked {
			st.mu.Unlock()
		}
	}()
	if !ok {
		writeUnsigned(c.w)
		return
	}
	in, ok := readSigned(c, r)
	if !ok {
		writeUnknown(c.w)
		return
	}
	if len(in.Pair) != 0 {
		writeUnsigned(c.w)
		return
	}
	pe := st.pending[in.Consumer]
	if pe == nil {
		if st.paired(in.Consumer) {
			writeUnsigned(c.w)
			return
		}
		writeUnknown(c.w)
		return
	}
	if in.Verify(pe.consumer) != nil {
		writeUnknown(c.w)
		return
	}
	if !in.Audience.Equal(st.id.ID()) {
		writeUnsigned(c.w)
		return
	}
	signer := st.id
	if refusal := st.freshness(&in, now, false); refusal.status != 0 {
		st.seal(c, &in, signer, refusal.status, refusal.reason, nil, nil, now)
		return
	}
	if pe.outcome == outcomePending {
		pe.wakeAll() // ends a held request from this key with pending
		ch := pe.wake
		held := pe
		held.held++
		defer func() { held.held-- }()
		st.mu.Unlock()
		locked = false
		timer := time.NewTimer(st.lim.Hold)
		select {
		case <-ch:
		case <-timer.C:
		case <-r.Context().Done():
		}
		timer.Stop()
		now, ok = st.lockServe()
		locked = true
		if !ok {
			writeUnsigned(c.w) // frozen during the hold (R12-1)
			return
		}
		// The newer entry for this key, if a retried finish replaced it;
		// if the request ended during the hold, the outcome it had then,
		// still signed (6.3: its signature passed checks 2 to 4).
		if cur := st.pending[in.Consumer]; cur != nil {
			pe = cur
		}
	}
	a := kit.Answer{Status: 200, Body: []byte(pe.outcome), Time: uint64(now.Unix())}
	switch pe.outcome {
	case outcomeAllowed:
		a.Pair, a.EpochC, a.EpochP = pe.pair[:], 1, 1
	case outcomeCancelled:
		a.Reason = pe.reason
	}
	st.sealAnswer(c, &in, signer, a)
}

// refusal is a signed refusal: a status and a reason code.
type refusal struct {
	status int
	reason string
}

// freshness is 6.2's checks 5 to 7: the timestamp within the window, past
// the start-up floor, and a nonce not seen (a full cache answers busy,
// but never to a revoke).
func (st *state) freshness(in *kit.Incoming, now time.Time, revoke bool) refusal {
	switch {
	case !kit.TimeOK(in.Time, now):
		return refusal{401, kit.ReasonTime}
	case kit.BeforeFloor(in.Time, st.cfg.Started):
		return refusal{503, kit.ReasonStarting}
	}
	switch st.nonces.Check(in.Consumer, in.Nonce, in.Time, now, revoke) {
	case kit.NonceReplay:
		return refusal{401, kit.ReasonReplay}
	case kit.NonceBusy:
		return refusal{503, kit.ReasonBusy}
	}
	return refusal{}
}
