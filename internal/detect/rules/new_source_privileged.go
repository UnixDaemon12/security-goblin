package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// auth.new_source_privileged parameters.
const (
	NewSourcePrivilegedID = "auth.new_source_privileged"
	MaxBaselineSubjects   = 1024                // (source, subject) pairs
	MaxBaselineAddrs      = 32                  // addresses per subject
	LearningPeriod        = 24 * time.Hour      // after first sight of a subject; no findings
	BaselineTTL           = 30 * 24 * time.Hour // an address unseen this long is forgotten
	FullAlertEvery        = time.Hour           // findings for a subject whose address set is full
	MaxBaselineJSON       = 4 << 20             // Import size limit
	maxPrivilegedNames    = 256
	// NewSourcePrivilegedRevision 2: a far-future clock is rebased on Tick
	// and baseline times ahead of it (or of the Import time) are clamped.
	// (v8: a forward clock jump between ticks moves the baseline times by
	// the jump instead of expiring the whole baseline. The revision stays
	// 2: findings and the state format are unchanged.)
	// NewSourcePrivilegedRevision 3 (v17, RC-ENG-7): a subject privileged
	// by name is keyed, and its findings grouped, by the case-folded name;
	// the state format is unchanged (older baselines fold on Import).
	NewSourcePrivilegedRevision = 3
	// BaselineJumpAfter: a Tick more than this after the previous Tick is
	// a forward clock jump (a host that booted with a clock behind and was
	// corrected, or a long pause); the addresses' last-seen times move
	// forward by the gap, so no address ages by the jump.
	BaselineJumpAfter = time.Hour
)

// ErrBaseline reports a rejected Import. It never includes the input.
var ErrBaseline = errors.New("rules: invalid baseline")

type baseSubject struct {
	first         time.Time
	addrs         map[netip.Addr]time.Time // address -> last success
	lastFullAlert time.Time
}

// NewSourcePrivileged fires when a privileged account signs in successfully
// from a remote address not in its learned baseline. A subject is privileged
// if its name is in the built-in or configured set, or the event carries the
// attribute privileged=true. The baseline is per (source, subject), with a
// subject privileged by name keyed case-folded.
//
// Not guaranteed: during LearningPeriod after a subject is first seen nothing
// fires, and whatever happens then (including an attacker's address) is
// learned. The baseline is in memory: after a restart it is rebuilt from the
// replayed detect.MaxWindow of events, which restarts the learning period,
// unless the engine persists it with Export and restores it with Import.
// Addresses unseen for BaselineTTL are forgotten; a subject with no addresses
// left is forgotten and relearned. When a subject already holds
// MaxBaselineAddrs addresses a new one cannot be learned: it is counted in
// Dropped and fires at most once per FullAlertEvery for that subject.
type NewSourcePrivileged struct {
	clk       clock
	names     map[string]struct{}
	m         map[pairKey]*baseSubject
	dropped   uint64
	lastSweep time.Time
	lastTick  time.Time // the previous Tick (zero: none)
	low       addrLow   // lower bound on the address times (v12)
	scans     uint64    // expiry passes that scanned the baseline (cost, for tests)
}

// addrLow is a lower bound on every address last-seen time in the
// baseline, kept so that an expiry pass with nothing to expire costs O(1)
// instead of a scan of every address (v12). Times with a monotonic clock
// reading and times without are bounded separately, because they compare
// differently (see keyMap). ok is false after a change that can move times
// earlier (a clamp, a forward-jump shift, an Import): the next pass scans
// and recomputes the bound.
type addrLow struct {
	ok         bool
	wall, mono time.Time
	hasW, hasM bool
}

// note records that an address time t now exists.
func (l *addrLow) note(t time.Time) {
	if hasMono(t) {
		if !l.hasM || t.Before(l.mono) {
			l.mono, l.hasM = t, true
		}
		return
	}
	if !l.hasW || t.Before(l.wall) {
		l.wall, l.hasW = t, true
	}
}

// noneDue reports whether no address can be older than BaselineTTL at now.
// It answers false (scan) when it cannot tell.
func (l *addrLow) noneDue(now time.Time) bool {
	if !l.ok {
		return false
	}
	if l.hasW && now.Sub(l.wall) > BaselineTTL {
		return false
	}
	if l.hasM && (!hasMono(now) || now.Sub(l.mono) > BaselineTTL) {
		return false
	}
	return true
}

// NewNewSourcePrivileged builds the rule. extra adds privileged account names
// (case-insensitive); empty, oversized or control-bearing names are ignored,
// and at most 256 extra names are used.
func NewNewSourcePrivileged(extra []string) *NewSourcePrivileged {
	r := &NewSourcePrivileged{names: make(map[string]struct{}), m: make(map[pairKey]*baseSubject)}
	for _, n := range builtinPrivileged {
		r.names[n] = struct{}{}
	}
	for i, n := range extra {
		if i >= maxPrivilegedNames {
			break
		}
		if n == "" || len(n) > event.MaxTextLen || event.SanitizeText(n) != n {
			continue
		}
		r.names[strings.ToLower(n)] = struct{}{}
	}
	return r
}

func (r *NewSourcePrivileged) ID() string       { return NewSourcePrivilegedID }
func (r *NewSourcePrivileged) Revision() uint16 { return NewSourcePrivilegedRevision }
func (r *NewSourcePrivileged) Describe() string {
	return "A privileged account signed in from an address it has not used before (after a 24-hour learning period)."
}

// baselineName returns the name the baseline is keyed by and whether the
// subject is privileged. A subject privileged by name is keyed by the same
// case-folded name used to decide that (RC-ENG-7): "Root" and "ROOT" share
// root's baseline instead of each starting a fresh learning period and
// taking a baseline slot. A subject privileged only by the event attribute
// is keyed as logged.
func (r *NewSourcePrivileged) baselineName(subject string, attrPriv bool) (string, bool) {
	if l := strings.ToLower(subject); r.isName(l) {
		return l, true
	}
	return subject, attrPriv
}

func (r *NewSourcePrivileged) isName(folded string) bool {
	_, ok := r.names[folded]
	return ok
}

// Privileged reports whether name is a privileged account name for this
// rule (built-in or configured), compared case-insensitively.
func (r *NewSourcePrivileged) Privileged(name string) bool { return r.isName(strings.ToLower(name)) }

func (r *NewSourcePrivileged) Observe(e *event.Event) []detect.Finding {
	if e.Kind != event.AuthAttempt || e.Outcome != event.OutcomeSuccess || e.Subject == "" ||
		!e.RemoteAddr.IsValid() {
		return nil
	}
	name, priv := r.baselineName(e.Subject, attrTrue(e, "privileged"))
	if !priv {
		return nil
	}
	now := r.clk.at(e.Received)
	k := pairKey{e.Source, name}
	a := addrKey(e.RemoteAddr)
	st := r.m[k]
	if st == nil {
		if len(r.m) >= MaxBaselineSubjects {
			if r.lastSweep.IsZero() || now.Sub(r.lastSweep) >= sweepEvery {
				r.expire(now)
			}
			if len(r.m) >= MaxBaselineSubjects {
				r.dropped++
				return nil
			}
		}
		r.m[k] = &baseSubject{first: now, addrs: map[netip.Addr]time.Time{a: now}}
		r.low.note(now)
		return nil
	}
	if _, ok := st.addrs[a]; ok {
		st.addrs[a] = now
		r.low.note(now)
		return nil
	}
	learning := now.Sub(st.first) < LearningPeriod
	if len(st.addrs) >= MaxBaselineAddrs {
		expireAddrs(st, now)
	}
	if len(st.addrs) < MaxBaselineAddrs {
		st.addrs[a] = now
		r.low.note(now)
		if learning {
			return nil
		}
	} else {
		r.dropped++
		if learning || (!st.lastFullAlert.IsZero() && now.Sub(st.lastFullAlert) < FullAlertEvery) {
			return nil
		}
		st.lastFullAlert = now
	}
	s := a.String()
	return []detect.Finding{{
		RuleID: NewSourcePrivilegedID, Revision: NewSourcePrivilegedRevision, Severity: detect.SevMedium, Confidence: detect.ConfLow,
		GroupKey: groupKey(e.Source, name), Title: "Privileged account signed in from a new address",
		At: now, Source: e.Source, Subject: e.Subject, RemoteAddr: s, Count: 1,
		Evidence: []detect.EventRef{{Source: e.Source, SourceEventID: e.SourceEventID}},
	}}
}

func expireAddrs(st *baseSubject, now time.Time) {
	for a, t := range st.addrs {
		if now.Sub(t) > BaselineTTL {
			delete(st.addrs, a)
		}
	}
}

// expire forgets addresses unseen for BaselineTTL and subjects left with
// none. When the lower bound on address times shows nothing is that old it
// returns at once; otherwise it scans and recomputes the bound.
func (r *NewSourcePrivileged) expire(now time.Time) {
	r.lastSweep = now
	if r.low.noneDue(now) {
		return
	}
	r.scans++
	low := addrLow{ok: true}
	for k, st := range r.m {
		expireAddrs(st, now)
		if len(st.addrs) == 0 {
			delete(r.m, k)
			continue
		}
		for _, t := range st.addrs {
			low.note(t)
		}
	}
	r.low = low
}

func (r *NewSourcePrivileged) Tick(t time.Time) []detect.Finding {
	if !r.lastTick.IsZero() {
		if gap := t.Sub(r.lastTick); gap > BaselineJumpAfter {
			// A forward jump (v8 SE-2): expiring against the new time
			// would forget every address at once (a boot clock behind by
			// more than BaselineTTL, then corrected), and the next save
			// would persist the empty baseline: 24 hours of learning, no
			// findings. Address ages are kept as they were at the
			// previous tick.
			shiftBaseline(r.m, gap)
			r.low.ok = false
			r.lastSweep = time.Time{}
		}
	}
	r.lastTick = t
	now, rebased := r.clk.tick(t)
	if rebased {
		// The baseline is learned knowledge, not a window: keep it, but
		// clamp times stamped in the future so addresses age out and the
		// learning period is measured from a real time.
		clampBaseline(r.m, now)
		r.low.ok = false
		r.lastSweep = time.Time{}
	}
	r.expire(now)
	return nil
}

// shiftBaseline moves every address's last-seen time forward by d, so no
// address ages by the jump. First-seen and full-alert times are not moved:
// leaving them behind can only end a learning period or a full-alert pause
// sooner (more findings, never fewer).
func shiftBaseline(m map[pairKey]*baseSubject, d time.Duration) {
	for _, st := range m {
		for a, t := range st.addrs {
			st.addrs[a] = t.Add(d)
		}
	}
}

// foldBaseline merges case variants of privileged names into the folded
// name's entry (a baseline saved before RC-ENG-7 keyed them as logged): the
// address sets are joined (the latest last-seen time wins; past
// MaxBaselineAddrs the least recently seen addresses go) and the earliest
// first-seen time is kept, so no learning period restarts.
func foldBaseline(m map[pairKey]*baseSubject, isName func(string) bool) {
	var variants []pairKey
	for k := range m {
		if l := strings.ToLower(k.b); l != k.b && isName(l) {
			variants = append(variants, k)
		}
	}
	sort.Slice(variants, func(i, j int) bool { return variants[i].b < variants[j].b })
	for _, k := range variants {
		v := m[k]
		delete(m, k)
		fk := pairKey{k.a, strings.ToLower(k.b)}
		dst := m[fk]
		if dst == nil {
			m[fk] = v
			continue
		}
		if v.first.Before(dst.first) {
			dst.first = v.first
		}
		for a, t := range v.addrs {
			if old, ok := dst.addrs[a]; !ok || t.After(old) {
				dst.addrs[a] = t
			}
		}
		for len(dst.addrs) > MaxBaselineAddrs {
			var oldest netip.Addr
			var ot time.Time
			for a, t := range dst.addrs {
				if !oldest.IsValid() || t.Before(ot) || (t.Equal(ot) && a.Less(oldest)) {
					oldest, ot = a, t
				}
			}
			delete(dst.addrs, oldest)
		}
	}
}

// clampBaseline moves every baseline time after now back to now.
func clampBaseline(m map[pairKey]*baseSubject, now time.Time) {
	for _, st := range m {
		if st.first.After(now) {
			st.first = now
		}
		if st.lastFullAlert.After(now) {
			st.lastFullAlert = now
		}
		for a, t := range st.addrs {
			if t.After(now) {
				st.addrs[a] = now
			}
		}
	}
}

// Stats: the baseline map is keyed by privileged accounts that signed in
// successfully, not by attacker-chosen failures, so it keeps refuse-at-cap
// (forgetting a subject would restart its learning period, which fails
// open); Evicted is always 0.
func (r *NewSourcePrivileged) Stats() detect.RuleStats {
	return detect.RuleStats{Entries: len(r.m), Capacity: MaxBaselineSubjects, Dropped: r.dropped, ClockRebased: r.clk.rebased}
}

type baselineDoc struct {
	V        int               `json:"v"`
	Subjects []baselineSubject `json:"subjects"`
}

type baselineSubject struct {
	Source  string         `json:"source"`
	Subject string         `json:"subject"`
	First   time.Time      `json:"first"`
	Addrs   []baselineAddr `json:"addrs"`
}

type baselineAddr struct {
	Addr string    `json:"addr"`
	Last time.Time `json:"last"`
}

// Export serializes the baseline as JSON (version 1), sorted for stable
// output. It contains account names and addresses: store it as you would
// events, never in logs or exports.
func (r *NewSourcePrivileged) Export() ([]byte, error) {
	doc := baselineDoc{V: 1, Subjects: make([]baselineSubject, 0, len(r.m))}
	for k, st := range r.m {
		bs := baselineSubject{Source: k.a, Subject: k.b, First: st.first.UTC(), Addrs: make([]baselineAddr, 0, len(st.addrs))}
		for a, t := range st.addrs {
			bs.Addrs = append(bs.Addrs, baselineAddr{Addr: a.String(), Last: t.UTC()})
		}
		sort.Slice(bs.Addrs, func(i, j int) bool { return bs.Addrs[i].Addr < bs.Addrs[j].Addr })
		doc.Subjects = append(doc.Subjects, bs)
	}
	sort.Slice(doc.Subjects, func(i, j int) bool {
		if doc.Subjects[i].Source != doc.Subjects[j].Source {
			return doc.Subjects[i].Source < doc.Subjects[j].Source
		}
		return doc.Subjects[i].Subject < doc.Subjects[j].Subject
	})
	return json.Marshal(doc)
}

// Import is ImportAt with the current wall-clock time.
func (r *NewSourcePrivileged) Import(b []byte) error { return r.ImportAt(b, time.Now()) }

// ImportAt replaces the baseline with one produced by Export. The input is
// treated as untrusted: it is size-limited, every field is validated against
// the event bounds and the baseline caps, and duplicates are rejected. On any
// error the current baseline is left unchanged and ErrBaseline is returned.
// Times after now (saved while the host clock was ahead) are clamped to now,
// so they age out and the learning period is measured from a real time;
// times are not otherwise judged. Callers pass a trusted time (the engine
// defers Import while its clock is outside the trusted range). A clock
// that was behind at Import is caught by the forward-jump check between
// later Ticks (see BaselineJumpAfter): the engine ticks once at start and
// then every TickEvery, so the correction lands between two Ticks.
func (r *NewSourcePrivileged) ImportAt(b []byte, now time.Time) error {
	if len(b) > MaxBaselineJSON {
		return ErrBaseline
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var doc baselineDoc
	if err := dec.Decode(&doc); err != nil || dec.More() || doc.V != 1 || len(doc.Subjects) > MaxBaselineSubjects {
		return ErrBaseline
	}
	m := make(map[pairKey]*baseSubject, len(doc.Subjects))
	for _, s := range doc.Subjects {
		if !event.ValidID(s.Source) || s.Subject == "" || len(s.Subject) > event.MaxTextLen ||
			event.SanitizeText(s.Subject) != s.Subject || s.First.IsZero() ||
			len(s.Addrs) == 0 || len(s.Addrs) > MaxBaselineAddrs {
			return ErrBaseline
		}
		k := pairKey{s.Source, s.Subject}
		if _, dup := m[k]; dup {
			return ErrBaseline
		}
		st := &baseSubject{first: s.First, addrs: make(map[netip.Addr]time.Time, len(s.Addrs))}
		for _, ba := range s.Addrs {
			a, err := netip.ParseAddr(ba.Addr)
			if err != nil || a.Zone() != "" || a != addrKey(a) || ba.Last.IsZero() {
				return ErrBaseline
			}
			if _, dup := st.addrs[a]; dup {
				return ErrBaseline
			}
			st.addrs[a] = ba.Last
		}
		m[k] = st
	}
	foldBaseline(m, r.isName)
	clampBaseline(m, now)
	r.m = m
	r.low.ok = false
	return nil
}
