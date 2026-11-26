package provider

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/netip"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
)

// session is one start's state until its finish (3.2): in memory only,
// 10 s from start.
type session struct {
	handle    [kit.SidLen]byte
	commit    [32]byte
	authority string
	bundles   []string
	eph       kit.Ephemeral // e_p; erased after a valid finish or at the end
	t2        kit.Transcript
	created   time.Time
	done      bool   // a valid finish arrived
	finished  []byte // that finish's exact body
	reply     []byte // and its reply, resent as is
}

// browserHeaders are the request headers start and finish refuse (4.2):
// a browser sends them, a suite client never does. Sec-Fetch-Mode alone is
// never refused.
var browserHeaders = []string{"Origin", "Cookie", "Referer", "Sec-Fetch-Site", "Sec-Fetch-Dest", "Sec-Fetch-User"}

// oneJSON reports exactly one Content-Type, application/json with at most
// charset=utf-8 (4.2): with two, a proxy that keeps the last one would
// see another media type than this tool.
func oneJSON(r *http.Request) bool {
	vals := r.Header.Values("Content-Type")
	return len(vals) == 1 && kit.JSONMediaType(vals[0])
}

func fromBrowser(r *http.Request) bool {
	for _, h := range browserHeaders {
		if len(r.Header.Values(h)) > 0 {
			return true
		}
	}
	return false
}

// serveStart is start (3.2, 4.2). Every failure is the unknown-path
// answer, with or without a window, and the gate HMAC is computed every
// time a body decodes: under the open window's code, or under the kit's
// random per-process code when none is open.
func (st *state) serveStart(c *call, r *http.Request) {
	if !c.guarded() {
		writeUnsigned(c.w)
		return
	}
	now, ok := st.lockServe()
	defer st.mu.Unlock()
	if !ok {
		writeUnsigned(c.w)
		return
	}
	if fromBrowser(r) {
		st.refuse(r, refusedBrowser, now)
		writeUnknown(c.w)
		return
	}
	if c.over || len(c.body) > kit.MaxStartBody || !oneJSON(r) {
		st.refuse(r, refusedBody, now)
		writeUnknown(c.w)
		return
	}
	b, err := kit.DecodeStart(c.body)
	if err != nil {
		st.refuse(r, refusedBody, now)
		writeUnknown(c.w)
		return
	}
	var code kit.Code
	if st.win != nil {
		code = st.win.code
	}
	if err := kit.CheckGate(code, b.Gate, b.Commit, b.Authority, b.Bundles); err != nil {
		addr := st.clientAddr(r)
		limited := st.failures.fail(failStart, addr, now, st.epoch)
		if limited {
			st.refuse(r, refusedLimited, now)
		} else {
			st.refuse(r, refusedGate, now)
			st.warnFailure(addr)
		}
		writeUnknown(c.w)
		return
	}
	w := st.win // the gate verified, so a window is open
	if w.onlyFrom.IsValid() && !w.onlyFrom.Contains(st.clientAddr(r)) {
		st.refuse(r, refusedOnlyFrom, now)
		writeUnknown(c.w)
		return
	}
	if w.gates[b.Gate] {
		st.refuse(r, refusedReplay, now)
		writeUnknown(c.w)
		return
	}
	if b.Authority != w.authority {
		st.refuse(r, refusedAuthority, now)
		writeUnknown(c.w)
		return
	}
	if len(st.live) >= st.lim.Sessions {
		st.refuse(r, refusedFull, now)
		writeUnknown(c.w)
		return
	}
	w.gates[b.Gate] = true
	w.proven++
	if w.proven > st.lim.ProvenStarts {
		st.refuse(r, refusedCap, now)
		st.cancelWindow(w.serial, reasonTooManyStarts)
		st.audit(Event{Kind: KindStartCap, Addr: st.clientAddr(r).String(), NeedsYou: NeedsStartCap})
		st.closeWindow(now, "start-cap")
		writeUnknown(c.w)
		return
	}
	s := &session{commit: b.Commit, authority: b.Authority, bundles: b.Bundles, eph: kit.NewEphemeral(), created: now}
	_, _ = rand.Read(s.handle[:]) // never fails: crypto/rand crashes the program instead
	var nP [kit.PairNonceLen]byte
	_, _ = rand.Read(nP[:])
	t1, err := kit.StartTranscript(b.Commit, b.Authority, b.Bundles, b.Gate)
	if err != nil {
		writeUnknown(c.w)
		return
	}
	s.t2 = t1.StartReply(s.handle, s.eph.Public(), nP)
	reply, err := kit.StartReply{Sid: s.handle, ProviderPub: s.eph.Public(), ProviderNonce: nP}.Encode()
	if err != nil {
		writeUnknown(c.w)
		return
	}
	st.live[s.handle] = s
	st.audit(Event{Kind: KindProvenStart, Addr: st.clientAddr(r).String()})
	writeJSON(c.w, reply)
}

// warnFailure raises Needs you on a window's first failing start (4.3).
// While no window is open it does the same work once per epoch and queues
// a record with no kind, which the audit queue drops: the first failure
// costs the same with or without a window.
func (st *state) warnFailure(addr netip.Addr) {
	log := st.refusals()
	if log.warned {
		return
	}
	log.warned = true
	e := Event{Kind: KindStartFailed, Addr: addr.String(), NeedsYou: NeedsFailure}
	if st.win == nil {
		e = Event{}
	}
	st.audit(e)
}

// serveFinish is finish (3.4, 4.2): an unknown or expired sid gets the
// unknown-path answer; on a live session every failure is the one
// generic failure, counted against the address (and the unknown-path
// answer once the address is limited), and the session lives on.
func (st *state) serveFinish(c *call, r *http.Request) {
	if !c.guarded() {
		writeUnsigned(c.w)
		return
	}
	now, ok := st.lockServe()
	defer st.mu.Unlock()
	if !ok {
		writeUnsigned(c.w)
		return
	}
	if fromBrowser(r) {
		st.refuse(r, refusedBrowser, now)
		writeUnknown(c.w)
		return
	}
	handle, ok := scanSid(c.body)
	s := st.live[handle]
	if !ok || s == nil {
		writeUnknown(c.w)
		return
	}
	addr := st.clientAddr(r)
	fail := func() {
		if st.failures.fail(failFinish, addr, now, st.epoch) {
			st.refuse(r, refusedLimited, now)
			writeUnknown(c.w)
			return
		}
		st.refuse(r, refusedFinish, now)
		// Each counted finish failure is a record (9); the window's first
		// failure raises Needs you (4.3). A live session means a window.
		e := Event{Kind: KindFinishFailed, Addr: addr.String()}
		if log := st.refusals(); !log.warned {
			log.warned, e.NeedsYou = true, NeedsFailure
		}
		st.audit(e)
		writeFailed(c.w)
	}
	if w := st.win; w != nil && w.onlyFrom.IsValid() && !w.onlyFrom.Contains(addr) {
		st.refuse(r, refusedOnlyFrom, now)
		writeUnknown(c.w)
		return
	}
	if c.over || !oneJSON(r) {
		fail()
		return
	}
	if s.done {
		if subtle.ConstantTimeCompare(c.body, s.finished) == 1 {
			writeJSON(c.w, s.reply)
			return
		}
		writeFailed(c.w)
		return
	}
	fb, err := kit.DecodeFinish(c.body)
	if err != nil || st.win == nil {
		fail()
		return
	}
	if err := kit.CheckCommit(s.commit, fb.ConsumerPub, fb.ConsumerNonce); err != nil {
		fail()
		return
	}
	t3 := s.t2.Reveal(s.handle, fb.ConsumerPub, fb.ConsumerNonce)
	sched, err := kit.DeriveSchedule(s.eph, fb.ConsumerPub, st.win.code, t3)
	if err != nil {
		fail()
		return
	}
	defer sched.Erase()
	t4 := t3.BoxC(fb.Box)
	if err := sched.CheckTagC(t4, fb.Tag); err != nil {
		fail()
		return
	}
	// The tag verified: from here no limit refuses this finish (4.3).
	box, err := sched.OpenBoxC(t3, fb.Box)
	if err != nil {
		st.refuse(r, refusedFinish, now)
		writeFailed(c.w)
		return
	}
	tlsP, ok := st.tlsOf(r)
	if !ok {
		st.refuse(r, refusedFinish, now)
		writeFailed(c.w)
		return
	}
	w := st.win
	kid := box.Identity.ID()
	if w.hasDone && !w.finished.Equal(kid) {
		st.refuse(r, refusedTwice, now)
		st.cancelWindow(w.serial, reasonTwice)
		st.audit(Event{Kind: KindTripwire, Fingerprint: kid.Grouped(), Addr: addr.String(), Reason: reasonTwice, NeedsYou: NeedsTwice})
		st.closeWindow(now, "tripwire")
		writeFailed(c.w)
		return
	}
	t5 := t4.TagC(fb.Tag)
	boxP, err := sched.SealBoxP(t5, st.id, st.cfg.Name, st.cfg.Software, st.cfg.Version, tlsP)
	if err != nil {
		writeFailed(c.w)
		return
	}
	tagP := sched.TagP(t5.BoxP(boxP))
	reply, err := kit.FinishReply{Box: boxP, Tag: tagP}.Encode()
	if err != nil {
		writeFailed(c.w)
		return
	}
	consumerWords, providerWords, err := sched.Words()
	if err != nil {
		writeFailed(c.w)
		return
	}
	w.finished, w.hasDone = kid, true
	s.done, s.finished, s.reply = true, bytes.Clone(c.body), reply
	s.eph.Erase()
	pe := &pending{consumer: box.Identity, name: box.Name, software: box.Software, version: box.Version, tls: box.TLS,
		bundles: s.bundles, addr: addr, proven: w.proven, provedAt: now, theirs: consumerWords, ours: providerWords,
		outcome: outcomePending, wake: make(chan struct{}), window: w.serial, auth: w.authority}
	if st.viaUntrusted(r) {
		pe.viaProxy = peer(r)
	}
	pe.until = now.Add(st.lim.Pending)
	if w.expires.After(pe.until) {
		pe.until = w.expires
	}
	if old := st.pending[kid]; old != nil {
		old.wakeAll() // the same key holder retried: this request replaces it
	}
	st.pending[kid] = pe
	st.audit(Event{Kind: KindFinish, Fingerprint: kid.Grouped(), Name: box.Name, Addr: addr.String()})
	writeJSON(c.w, reply)
}

// tlsOf is tls_p for this request (3.5): behind-proxy only when a trusted
// proxy forwarded it, the served certificate's SPKI over TLS here, none
// over plain HTTP. Over TLS without a served identity there is no honest
// value, and finish fails.
func (st *state) tlsOf(r *http.Request) (kit.TLSIdentity, bool) {
	switch {
	case st.behindProxy(r):
		return kit.TLSBehindProxy(), true
	case r.TLS != nil:
		if st.cfg.ServedSPKI == nil {
			return kit.TLSIdentity{}, false
		}
		return st.cfg.ServedSPKI(r.TLS.ServerName)
	}
	return kit.TLSNone(), true
}

// scanSid finds the top-level "sid" of a finish body, also of one cut
// short at the guard's limit or sent with the wrong media type, so a live
// session's failure is told from an unknown sid (4.2). It reads JSON
// tokens up to "sid" and nothing after it; anything else is no sid.
func scanSid(body []byte) ([kit.SidLen]byte, bool) {
	var out [kit.SidLen]byte
	d := json.NewDecoder(bytes.NewReader(body))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return out, false
	}
	for d.More() {
		t, err := d.Token()
		k, ok := t.(string)
		if err != nil || !ok {
			return out, false
		}
		if k != "sid" {
			var skip json.RawMessage
			if err := d.Decode(&skip); err != nil {
				return out, false
			}
			continue
		}
		t, err = d.Token()
		v, ok := t.(string)
		if err != nil || !ok {
			return out, false
		}
		b, err := kit.ParseB64(v)
		if err != nil || len(b) != kit.SidLen {
			return out, false
		}
		copy(out[:], b)
		return out, true
	}
	return out, false
}
