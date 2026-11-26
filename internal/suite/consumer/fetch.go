package consumer

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
)

// signedExchange signs req with id (6.2), sends it and opens the answer as
// a consumer does (6.3): check 1 by construction (the request it waits on
// is this one), checks 2 and 3 in kit.OpenResponse against the provider
// key it addressed. An answer without a signature is classified, and never
// acted on (6.3: it never deletes a pin or marks a pair removed).
func (st *state) signedExchange(ctx context.Context, cl *http.Client, id kit.Identity, provider kit.PublicKey, authority string,
	req kit.Request, body []byte) (kit.Opened, error) {
	req.Time = uint64(st.cfg.Now().Unix())
	req.BodyHash = kit.BodyHash(body)
	x := kit.NewEphemeral()
	defer x.Erase()
	hdr, _, err := kit.SignRequest(id, x, req)
	if err != nil {
		return kit.Opened{}, ErrBadAnswer
	}
	target := req.Path
	if req.Query != "" {
		target += "?" + req.Query
	}
	in, err := kit.ReadRequest(hdr, req.Method, target, body)
	if err != nil {
		return kit.Opened{}, ErrBadAnswer
	}
	ct := ""
	if body != nil {
		ct = kit.SealedContentType
	}
	a, err := exchange(ctx, cl, req.Method, authority+target, ct, body, map[string]string{kit.RequestHeader: hdr}, kit.MaxResponseBody)
	if err != nil {
		return kit.Opened{}, err
	}
	if a.header == "" {
		return kit.Opened{}, unsignedError(a)
	}
	o, err := kit.OpenResponse(provider, &in.Request, x, a.header, a.status, a.contentType, a.body)
	if err != nil {
		if errors.Is(err, kit.ErrMalformed) && len(a.body) > kit.MaxResponseBody {
			return kit.Opened{}, ErrTooLarge
		}
		return kit.Opened{}, ErrBadAnswer
	}
	return o, nil
}

// Result is a fetched view with its freshness: when this tool received
// it, the provider's own timestamp and generation, its age now and
// whether it came from the cache. Callers label sibling data with these,
// never as proof.
type Result struct {
	Body               []byte
	Pair               string
	View               string
	Version            uint64
	ReceivedAt         time.Time
	ProviderTime       time.Time
	ProviderGeneration uint64
	Age                time.Duration
	FromCache          bool
}

type cacheKey struct {
	pair    kit.PairID
	view    string
	version uint64
}

type cached struct {
	res Result
	at  time.Time
}

// Fetch reads view (a bundle name, served at /api/suite/v1/<view>) at
// version from the paired tool pair (the pair ID's 26-character form).
// The link must have requested that bundle and version. A cached answer
// younger than MaxAge is returned as is. Only a 200 with no reason is a
// result; every signed refusal is an *AnswerError or one of the
// lifecycle errors (ErrRevoked, ErrFrozen, ErrForeignRotation).
func (c *Client) Fetch(ctx context.Context, pair, view string, version uint64) (Result, error) {
	st := c.state()
	pid, ok := parsePair(pair)
	if !ok {
		return Result{}, ErrNoLink
	}
	key := cacheKey{pid, view, version}
	st.mu.Lock()
	l := st.links[pid]
	switch {
	case l == nil:
		st.mu.Unlock()
		return Result{}, ErrNoLink
	case l.state != StateActive:
		st.mu.Unlock()
		return Result{}, ErrLinkState
	case !slices.Contains(l.bundles, kit.BundleVersion{Name: view, Version: version}):
		st.mu.Unlock()
		return Result{}, ErrNotRequested
	}
	now := st.cfg.Now()
	if e := st.cache[key]; e != nil && now.Sub(e.at) < st.maxAge && !now.Before(e.at) {
		r := e.res
		r.Body = slices.Clone(r.Body)
		r.Age, r.FromCache = now.Sub(e.at), true
		st.mu.Unlock()
		return r, nil
	}
	cl, err := st.clientFor(l)
	if err != nil {
		st.mu.Unlock()
		return Result{}, err
	}
	snap := *l
	ident, gen := st.id, st.gen
	st.mu.Unlock()

	req := kit.Request{Audience: snap.provider.ID(), Pair: snap.pair[:], EpochC: snap.epochC, EpochP: snap.epochP,
		Method: http.MethodGet, Path: pathPrefix + view, Generation: gen, SeenGeneration: snap.peerGen}
	if _, _, err := kit.CanonicalTarget(req.Path); err != nil || strings.Count(req.Path, "/") != 4 {
		return Result{}, ErrNotRequested
	}
	sent := st.cfg.Now()
	cctx, cancel := context.WithTimeout(ctx, st.timeouts.Fetch)
	defer cancel()
	o, err := st.signedExchange(cctx, cl, ident, snap.provider, snap.authority, req, nil)
	if err != nil {
		return Result{}, err
	}
	if err := c.afterAnswer(pid, &snap, o, sent); err != nil {
		if errors.Is(err, ErrForeignRotation) {
			_ = c.sendRevoke(ctx, pid) // 6.5: revoke with the key this tool holds; retried by RetryRevokes
		}
		return Result{}, err
	}
	if o.Status != http.StatusOK || o.Reason != "" {
		return Result{}, &AnswerError{Status: o.Status, Reason: o.Reason}
	}
	recv := st.cfg.Now()
	res := Result{Body: o.Body, Pair: pairText(pid), View: view, Version: version, ReceivedAt: recv,
		ProviderTime: time.Unix(int64(min(o.Time, uint64(kit.MaxNumber))), 0).UTC(), ProviderGeneration: o.Generation}
	st.mu.Lock()
	if cur := st.links[pid]; cur != nil && cur.state == StateActive {
		if len(st.cache) >= maxCache {
			st.evictOldest()
		}
		st.cache[key] = &cached{res: Result{Body: slices.Clone(o.Body), Pair: res.Pair, View: view, Version: version,
			ReceivedAt: recv, ProviderTime: res.ProviderTime, ProviderGeneration: o.Generation}, at: recv}
	}
	st.mu.Unlock()
	return res, nil
}

func (st *state) evictOldest() {
	var oldest cacheKey
	var at time.Time
	first := true
	for k, e := range st.cache {
		if first || e.at.Before(at) {
			oldest, at, first = k, e.at, false
		}
	}
	delete(st.cache, oldest)
}

// afterAnswer is the consumer's check 4 of 6.3 and what a verified answer
// changes: the pair ID and epochs must be the link's; a provider rotation
// statement moves the link to the new key (6.5); a generation that went
// backwards on a request sent after the highest was recorded freezes the
// link (6.7); "revoked" deletes it (6.6); "backwards" freezes every link;
// "frozen" freezes it; "rotated-away" (this tool never rotates) freezes
// it and revokes it (6.5).
func (c *Client) afterAnswer(pid kit.PairID, snap *link, o kit.Opened, sent time.Time) error {
	st := c.state()
	st.mu.Lock()
	defer st.mu.Unlock()
	// A provider rotation statement (6.5): verified against the key this
	// link holds, for this pair, the provider role, the next epoch and
	// this tool as audience. While it is attached the answer carries the
	// record's new epoch_p.
	var rot *kit.Rotation
	if len(o.Attached) > 0 {
		r, err := kit.VerifyRotation(o.Attached, snap.provider)
		if err == nil && r.Pair == pid && r.Role == kit.RoleProvider && r.Epoch == snap.epochP+1 && r.Audience.Equal(st.id.ID()) {
			rot = &r
		}
	}
	epochOK := o.EpochP == snap.epochP || (rot != nil && o.EpochP == rot.Epoch)
	if len(o.Pair) != 16 || [16]byte(o.Pair) != pid || o.EpochC != snap.epochC || !epochOK {
		return ErrBadAnswer
	}
	l := st.links[pid]
	if l == nil {
		return ErrNoLink
	}
	if l.provider != snap.provider || l.epochC != snap.epochC || l.epochP != snap.epochP {
		return ErrLinkState // changed while this request was out
	}
	switch o.Reason {
	case kit.ReasonRevoked:
		err := st.change(func() { delete(st.links, pid) }, func() { st.links[pid] = l })
		if err != nil {
			// The deletion is not written: keep the link, frozen in
			// memory, never active (RC-SUITE-4).
			l.state = StateFrozen
			return err
		}
		st.dropLink(l)
		return ErrRevoked
	// The freezes below stay in memory even when they cannot be saved
	// (tighten): a provider's freeze or the rollback check is never undone
	// back to active (RC-SUITE-4).
	case kit.ReasonBackwards:
		_ = st.tighten(func() {
			for _, x := range st.links {
				if x.state == StateActive {
					x.state = StateFrozen
				}
			}
		})
		return ErrFrozen
	case kit.ReasonFrozen:
		_ = st.tighten(func() { l.state = StateFrozen })
		return ErrFrozen
	case kit.ReasonRotatedAway:
		_ = st.tighten(func() { l.state = StateRevoking })
		return ErrForeignRotation
	}
	// Rollback check (6.7): only on a request sent after the highest was
	// recorded.
	if o.Generation < l.peerGen && sent.After(l.peerGenAt) {
		_ = st.tighten(func() { l.state = StateFrozen })
		return ErrFrozen
	}
	if rot != nil {
		was, wasEp := l.provider, l.epochP
		if err := st.change(func() { l.provider, l.epochP = rot.New, rot.Epoch },
			func() { l.provider, l.epochP = was, wasEp }); err != nil {
			return err
		}
		if cl := st.clients[pid]; cl != nil {
			cl.CloseIdleConnections()
		}
	}
	if o.Generation > l.peerGen {
		was, wasAt := l.peerGen, l.peerGenAt
		now := st.cfg.Now()
		if err := st.change(func() { l.peerGen, l.peerGenAt = o.Generation, now }, func() { l.peerGen, l.peerGenAt = was, wasAt }); err != nil {
			return err
		}
	}
	return nil
}

// Revoke stops using a link at once and sends a signed revoke (6.6). On a
// signed "revoked" the link, its pin and the peer key are deleted. Without
// one the link stays "revocation pending" (ErrRevokePending) and
// RetryRevokes sends it again; the caller backs off (1 minute doubling to
// 1 hour) and keeps the item in Needs you.
func (c *Client) Revoke(ctx context.Context, pair string) error {
	st := c.state()
	pid, ok := parsePair(pair)
	if !ok {
		return ErrNoLink
	}
	st.mu.Lock()
	l := st.links[pid]
	if l == nil {
		st.mu.Unlock()
		return ErrNoLink
	}
	if l.state != StateRevoking {
		was := l.state
		if err := st.change(func() { l.state = StateRevoking }, func() { l.state = was }); err != nil {
			st.mu.Unlock()
			return err
		}
	}
	st.mu.Unlock()
	return c.sendRevoke(ctx, pid)
}

// RetryRevokes sends every pending revoke once more and reports how many
// are still pending.
func (c *Client) RetryRevokes(ctx context.Context) int {
	st := c.state()
	st.mu.Lock()
	var ids []kit.PairID
	for _, l := range st.links {
		if l.state == StateRevoking {
			ids = append(ids, l.pair)
		}
	}
	st.mu.Unlock()
	left := 0
	for _, id := range ids {
		if c.sendRevoke(ctx, id) != nil {
			left++
		}
	}
	return left
}

func (c *Client) sendRevoke(ctx context.Context, pid kit.PairID) error {
	st := c.state()
	st.mu.Lock()
	l := st.links[pid]
	if l == nil {
		st.mu.Unlock()
		return nil
	}
	cl, err := st.clientFor(l)
	snap := *l
	ident, gen := st.id, st.gen
	st.mu.Unlock()
	if err != nil {
		return ErrRevokePending
	}
	stmt := kit.Revoke{Pair: pid, Audience: snap.provider.ID(), Time: uint64(st.cfg.Now().Unix())}
	body, err := stmt.Frame()
	if err != nil {
		return ErrRevokePending
	}
	req := kit.Request{Audience: snap.provider.ID(), Pair: pid[:], EpochC: snap.epochC, EpochP: snap.epochP,
		Method: http.MethodPost, Path: pathRevoke, Generation: gen, SeenGeneration: snap.peerGen}
	cctx, cancel := context.WithTimeout(ctx, st.timeouts.Fetch)
	defer cancel()
	o, err := st.signedExchange(cctx, cl, ident, snap.provider, snap.authority, req, body)
	if err != nil || o.Reason != kit.ReasonRevoked || len(o.Pair) != 16 || [16]byte(o.Pair) != pid {
		return ErrRevokePending
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	cur := st.links[pid]
	if cur == nil {
		return nil
	}
	if err := st.change(func() { delete(st.links, pid) }, func() { st.links[pid] = cur }); err != nil {
		return ErrRevokePending
	}
	st.dropLink(cur)
	return nil
}
