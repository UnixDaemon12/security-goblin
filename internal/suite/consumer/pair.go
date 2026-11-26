package consumer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
	"github.com/UnixDaemon12/security-goblin/internal/suite/hidden"
)

// Pairing paths (3.2, 3.4, 3.9).
const (
	pathStart  = "/api/suite/v1/pair/start"
	pathFinish = "/api/suite/v1/pair/finish"
	pathStatus = "/api/suite/v1/pair/status"
	pathRevoke = "/api/suite/v1/revoke"
	pathPrefix = "/api/suite/v1/"
)

// pending is a pairing that finished on the wire and waits for the words
// and a signed "allowed" (3.8). Memory only.
type pending struct {
	id        string
	authority string
	bundles   []kit.BundleVersion
	box       kit.Box
	mode      string
	pin       [32]byte
	own       [3]string // this tool's words, to show
	want      [3]string // the provider's words, to check
	strikes   int
	wordsOK   bool
	expires   time.Time
}

// PendingView is the confirm screen (3.8): never the words it checks.
type PendingView struct {
	ID          string
	Name        string // self-declared; the page escapes it, the CLI strips control characters
	Software    string
	Version     string
	Fingerprint string // the provider's key, grouped
	Authority   string
	TLSMode     string // ca, pin or http
	Pin         string // pin mode: the SPKI hash to confirm with the words
	Words       [3]string
	Conflicts   []LinkView // links with this name or this key already
	Expires     time.Time
}

// String gives "consumer.PendingView": it holds this tool's words.
func (PendingView) String() string { return "consumer.PendingView" }

// GoString gives "consumer.PendingView".
func (v PendingView) GoString() string { return v.String() }

// Format gives "consumer.PendingView" for every verb and flag.
func (v PendingView) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, v.String()) }

// LogValue gives "consumer.PendingView" in log/slog.
func (v PendingView) LogValue() slog.Value { return slog.StringValue(v.String()) }

func (st *state) pendingView(p *pending) PendingView {
	v := PendingView{ID: p.id, Name: p.box.Name, Software: p.box.Software, Version: p.box.Version,
		Fingerprint: p.box.Identity.ID().Grouped(), Authority: p.authority, TLSMode: p.mode, Words: p.own, Expires: p.expires}
	if p.mode == ModePin {
		v.Pin = pinText(p.pin)
	}
	for _, l := range st.sortedLinks() {
		if l.name == p.box.Name || l.provider.ID().Equal(p.box.Identity.ID()) {
			v.Conflicts = append(v.Conflicts, l.view())
		}
	}
	return v
}

// sweep drops expired pendings and used-code hashes.
func (st *state) sweep(now time.Time) {
	for id, p := range st.pending {
		if !now.Before(p.expires) {
			delete(st.pending, id)
		}
	}
	for h, u := range st.codes {
		if !now.Before(u.until) {
			delete(st.codes, h)
		}
	}
}

// takeStart counts one start under a code (3.2: at most two per code,
// remembered 10 minutes).
func (st *state) takeStart(h [32]byte, now time.Time) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweep(now)
	u := st.codes[h]
	if u == nil {
		if len(st.codes) >= maxCodes {
			return ErrTooManyPending
		}
		u = &usedCode{until: now.Add(codeMemory)}
		st.codes[h] = u
	}
	if u.starts >= maxStartsByCode {
		return ErrCodeUsed
	}
	u.starts++
	return nil
}

// StartPairing pairs with the provider at address with the code the admin
// pasted (read from the paste field or the terminal, never an argument or
// the environment), requesting bundles. It runs start and finish and the
// consumer's checks of box_p and the TLS mode (3.2 to 3.5), and returns
// the confirm screen. Nothing is stored durably and nothing is used until
// Confirm.
func (c *Client) StartPairing(ctx context.Context, address string, code hidden.Text, bundles []kit.BundleVersion) (PendingView, error) {
	st := c.state()
	authority, err := normalizeAddress(address)
	if err != nil {
		return PendingView{}, err
	}
	if _, err := kit.JoinBundleVersions(bundles); err != nil {
		return PendingView{}, ErrNotRequested
	}
	names := make([]string, 0, len(bundles))
	for _, b := range bundles {
		names = append(names, b.Name)
	}
	if err := kit.CheckBundles(names); err != nil {
		return PendingView{}, ErrNotRequested
	}
	kc, err := kit.ParseCode(code.Value())
	if err != nil {
		return PendingView{}, ErrCode // a typo never costs an attempt (1)
	}
	defer kc.Erase()
	h := codeHash(kc.Text())
	st.mu.Lock()
	st.sweep(st.cfg.Now())
	full := len(st.pending) >= maxPending
	st.mu.Unlock()
	if full {
		return PendingView{}, ErrTooManyPending
	}
	cl, pc, err := st.pairingClient(authority)
	if err != nil {
		return PendingView{}, err
	}
	defer cl.CloseIdleConnections()

	// start, retried at most once and only when no reply arrived (3.2);
	// every attempt uses a fresh opening and counts as a start.
	var (
		open  kit.Opening
		t1    kit.Transcript
		reply kit.StartReply
		got   bool
	)
	for attempt := 0; attempt < 2 && !got; attempt++ {
		if err := st.takeStart(h, st.cfg.Now()); err != nil {
			return PendingView{}, err
		}
		if open != (kit.Opening{}) {
			open.Erase()
		}
		open = kit.NewOpening()
		commit := open.Commit()
		gate, err := kit.Gate(kc, commit, authority, names)
		if err != nil {
			return PendingView{}, ErrCode
		}
		if t1, err = kit.StartTranscript(commit, authority, names, gate); err != nil {
			return PendingView{}, ErrReply
		}
		body, err := kit.StartBody{Commit: commit, Authority: authority, Bundles: names, Gate: gate}.Encode()
		if err != nil {
			return PendingView{}, ErrReply
		}
		cctx, cancel := context.WithTimeout(ctx, st.timeouts.Pair)
		a, err := exchange(cctx, cl, http.MethodPost, authority+pathStart, "application/json", body, nil, maxPairingReply)
		cancel()
		switch {
		case err != nil && isClassified(err):
			return PendingView{}, err
		case err != nil:
			continue // no reply: one retry
		case a.status != http.StatusOK || !kit.JSONMediaType(a.contentType):
			return PendingView{}, ErrStartRefused
		}
		if reply, err = kit.DecodeStartReply(a.body); err != nil {
			return PendingView{}, ErrReply
		}
		got = true
	}
	defer open.Erase()
	if !got {
		return PendingView{}, ErrStartRefused
	}

	t2 := t1.StartReply(reply.Sid, reply.ProviderPub, reply.ProviderNonce)
	eC, nC := open.Reveal()
	t3 := t2.Reveal(reply.Sid, eC, nC)
	sched, err := kit.DeriveSchedule(open.Ephemeral(), reply.ProviderPub, kc, t3)
	if err != nil {
		return PendingView{}, ErrReply
	}
	defer sched.Erase()
	st.mu.Lock()
	id := st.id
	st.mu.Unlock()
	boxC, err := sched.SealBoxC(t3, id, st.cfg.Name, st.cfg.Software, st.cfg.Version, st.cfg.OwnTLS)
	if err != nil {
		return PendingView{}, ErrReply
	}
	t4 := t3.BoxC(boxC)
	tagC := sched.TagC(t4)
	t5 := t4.TagC(tagC)
	fin, err := kit.FinishBody{Sid: reply.Sid, ConsumerPub: eC, ConsumerNonce: nC, Box: boxC, Tag: tagC}.Encode()
	if err != nil {
		return PendingView{}, ErrReply
	}
	cctx, cancel := context.WithTimeout(ctx, st.timeouts.Pair)
	a, err := exchange(cctx, cl, http.MethodPost, authority+pathFinish, "application/json", fin, nil, maxPairingReply)
	cancel()
	if err != nil {
		if isClassified(err) {
			return PendingView{}, err
		}
		return PendingView{}, ErrFinishRefused // a failed finish never restarts on its own (3.2)
	}
	if a.status != http.StatusOK || !kit.JSONMediaType(a.contentType) {
		return PendingView{}, ErrFinishRefused
	}
	fr, err := kit.DecodeFinishReply(a.body)
	if err != nil {
		return PendingView{}, ErrReply
	}
	if err := sched.CheckTagP(t5.BoxP(fr.Box), fr.Tag); err != nil {
		return PendingView{}, ErrReply
	}
	box, err := sched.OpenBoxP(t5, fr.Box)
	if err != nil {
		return PendingView{}, ErrReply
	}
	mode, pin, err := decideMode(authority, pc, box.TLS)
	if err != nil {
		return PendingView{}, err
	}
	own, want, err := sched.Words()
	if err != nil {
		return PendingView{}, ErrReply
	}
	var rid [8]byte
	_, _ = rand.Read(rid[:])
	p := &pending{id: hex.EncodeToString(rid[:]), authority: authority, bundles: append([]kit.BundleVersion(nil), bundles...),
		box: box, mode: mode, pin: pin, own: own, want: want}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.cfg.Now()
	st.sweep(now)
	if len(st.pending) >= maxPending {
		return PendingView{}, ErrTooManyPending
	}
	p.expires = now.Add(pendingLife)
	st.pending[p.id] = p
	return st.pendingView(p), nil
}

// isClassified reports an error that ends a pairing at once, without a
// retry: refusals this side decided, not a lost reply.
func isClassified(err error) bool {
	for _, e := range []error{ErrRedirect, ErrEncoding, ErrTooLarge, ErrTLS, ErrTLSChanged, ErrPeerAddress, ErrPlainHTTP, ErrAddress} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// Pending is the confirm screen of a pending pairing.
func (c *Client) Pending(id string) (PendingView, error) {
	st := c.state()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweep(st.cfg.Now())
	p := st.pending[id]
	if p == nil {
		return PendingView{}, ErrNoPending
	}
	return st.pendingView(p), nil
}

// Cancel drops a pending pairing.
func (c *Client) Cancel(id string) {
	st := c.state()
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.pending, id)
}

// Confirm checks the three words the admin typed from the provider's
// screen (3.6: constant time, three wrong entries cancel), then asks the
// provider's signed status (3.9) and stores the link durably only on a
// signed "allowed" bound to this request (3.8). ErrPending means the
// words matched and the provider has not decided yet: call Confirm again
// (the words are remembered).
func (c *Client) Confirm(ctx context.Context, id string, typed hidden.Text) (LinkView, error) {
	st := c.state()
	st.mu.Lock()
	st.sweep(st.cfg.Now())
	p := st.pending[id]
	if p == nil {
		st.mu.Unlock()
		return LinkView{}, ErrNoPending
	}
	if !p.wordsOK {
		if !kit.MatchWords(typed.Value(), p.want) {
			p.strikes++
			if p.strikes >= maxStrikes {
				delete(st.pending, id)
				st.mu.Unlock()
				return LinkView{}, ErrWordsCancelled
			}
			st.mu.Unlock()
			return LinkView{}, ErrWrongWords
		}
		p.wordsOK = true
	}
	ident := st.id
	authority, providerKey, mode, pin := p.authority, p.box.Identity, p.mode, p.pin
	st.mu.Unlock()

	tmp := &link{authority: authority, mode: mode, pin: pin}
	cl, err := st.newClient(tmp)
	if err != nil {
		return LinkView{}, err
	}
	defer cl.CloseIdleConnections()
	req := kit.Request{Audience: providerKey.ID(), Method: http.MethodGet, Path: pathStatus, BodyHash: kit.BodyHash(nil)}
	cctx, cancel := context.WithTimeout(ctx, st.timeouts.Status)
	defer cancel()
	o, err := st.signedExchange(cctx, cl, ident, providerKey, authority, req, nil)
	if err != nil {
		return LinkView{}, err
	}
	if o.Status != http.StatusOK || len(o.Body) == 0 {
		return LinkView{}, &AnswerError{Status: o.Status, Reason: o.Reason}
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.pending[id] != p {
		return LinkView{}, ErrNoPending
	}
	switch string(o.Body) {
	case "pending":
		return LinkView{}, ErrPending
	case "denied":
		delete(st.pending, id)
		return LinkView{}, ErrDenied
	case "cancelled":
		delete(st.pending, id)
		return LinkView{}, ErrCancelled
	case "allowed":
	default:
		return LinkView{}, ErrBadAnswer
	}
	if len(o.Pair) != 16 || o.EpochC != 1 || o.EpochP != 1 {
		return LinkView{}, ErrBadAnswer
	}
	var pair kit.PairID
	copy(pair[:], o.Pair)
	if st.links[pair] != nil {
		return LinkView{}, ErrBadAnswer
	}
	if len(st.links) >= maxLinks {
		return LinkView{}, ErrTooManyLinks
	}
	now := st.cfg.Now()
	l := &link{pair: pair, name: p.box.Name, software: p.box.Software, version: p.box.Version, authority: authority,
		provider: providerKey, epochC: 1, epochP: 1, mode: mode, pin: pin, bundles: p.bundles, peerGen: o.Generation,
		peerGenAt: now, state: StateActive, confirmed: now}
	if err := st.change(func() { st.links[pair] = l }, func() { delete(st.links, pair) }); err != nil {
		return LinkView{}, err
	}
	delete(st.pending, id)
	return l.view(), nil
}
