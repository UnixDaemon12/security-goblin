// Package rules is Security Goblin's v1 detection rule pack.
//
// Every rule implements detect.Rule and follows the same discipline:
//
//   - Windows use event.Received, clamped per rule so time never moves
//     backwards: an event that arrives out of order is treated as if it was
//     received at the latest time the rule has already seen.
//   - A Tick more than ClockRebaseAfter behind the rule's clock rebases the
//     clock to the Tick time and drops window state stamped in the future
//     (RuleStats.ClockRebased), so one far-ahead host clock reading cannot
//     pin a rule in the future.
//   - Every map of tracked keys has a hard cap. Maps keyed by log content
//     (accounts, addresses) use keyMap: when full, after an expiry sweep, the
//     least recently seen key below every threshold is evicted to admit a
//     new one (RuleStats.Evicted), with a per-source fair share, and keys at
//     or past a threshold go last. A new key that cannot be admitted is
//     counted in RuleStats.Dropped (a visible blind spot).
//   - Findings carry a fixed Title chosen by the rule (no log content) and at
//     most detect.MaxEvidence references: the first contributing event and
//     the most recent ones.
//
// What is NOT guaranteed: rules only see what sources send and parsers
// recognise, so a quiet rule pack is not evidence that nothing happened.
// State lives in memory. After a restart the engine rebuilds it by replaying
// the last detect.MaxWindow of stored events, so the privileged-address
// baseline shrinks to that window unless it is persisted with
// NewSourcePrivileged.Export/Import. Rules are not safe for concurrent use;
// the engine drives them from one goroutine.
package rules

import (
	"net/netip"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// sweepEvery limits how often a full map triggers an expiry sweep from
// Observe, so a flood of new keys at capacity costs one sweep per second of
// trusted time instead of one per event.
const sweepEvery = time.Second

// Options configures the default rule pack.
type Options struct {
	// PrivilegedNames adds account names treated as privileged by
	// auth.new_source_privileged, on top of the built-in set (root, admin,
	// administrator, root@pam). Compared case-insensitively.
	PrivilegedNames []string
	// AddrBurstThreshold sets how many failed sign-ins from one remote
	// address within AddrBurstWindow fire auth.addr_failure_burst. 0 means
	// AddrBurstDefaultThreshold; other values must lie in
	// [AddrBurstMinThreshold, AddrBurstMaxThreshold] (ValidateOptions).
	AddrBurstThreshold int
}

// ValidateOptions reports an option outside its documented range.
func ValidateOptions(o Options) error {
	if t := o.AddrBurstThreshold; t != 0 && (t < AddrBurstMinThreshold || t > AddrBurstMaxThreshold) {
		return errAddrBurstThreshold
	}
	return nil
}

// Default returns a fresh instance of every v1 rule, in a stable order.
func Default(o Options) []detect.Rule {
	return []detect.Rule{
		NewFailureBurst(),
		NewSpray(),
		NewSuccessAfterFailures(),
		NewNewSourcePrivileged(o.PrivilegedNames),
		NewPrivilegeChange(),
		NewFirewallBlock(),
		NewConfigChange(),
		NewSourceSilent(),
		NewAddrFailureBurst(o.AddrBurstThreshold),
	}
}

// ClockRebaseAfter bounds how far a Tick may lag behind a rule's clock
// before the rule decides its clock was pushed into the future (one record
// or Tick stamped while the host clock was far ahead) and rebases to the
// Tick time. Events are only ever clamped, never rebased: Tick carries the
// engine's current trusted time, an event's receipt time may legitimately
// lag a little. Documented default; a safety guarantee, not configurable.
const ClockRebaseAfter = 10 * time.Minute

// clock keeps one rule's notion of trusted time monotonic, except for an
// explicit rebase on Tick (see ClockRebaseAfter).
type clock struct {
	last    time.Time
	rebased uint64
}

func (c *clock) at(t time.Time) time.Time {
	if t.Before(c.last) {
		return c.last
	}
	c.last = t
	return t
}

// tick is at for a Tick time. When t lies more than ClockRebaseAfter behind
// the clock, the clock moves back to t, the rebase is counted, and rebased
// is true: the caller must then drop (or clamp) state stamped after t,
// because windows measured from future times never expire correctly.
func (c *clock) tick(t time.Time) (now time.Time, rebased bool) {
	if c.last.Sub(t) > ClockRebaseAfter {
		c.last = t
		c.rebased++
		return t, true
	}
	return c.at(t), false
}

// evidence keeps the first reference plus a ring of the most recent ones.
type evidence struct {
	refs [detect.MaxEvidence]detect.EventRef
	n    int // references ever added since the last reset
}

const ringSlots = detect.MaxEvidence - 1

func (v *evidence) add(e *event.Event) {
	r := detect.EventRef{Source: e.Source, SourceEventID: e.SourceEventID}
	if v.n == 0 {
		v.refs[0] = r
	} else {
		v.refs[1+(v.n-1)%ringSlots] = r
	}
	v.n++
}

// list returns a fresh slice: the first reference, then the retained recent
// ones oldest to newest.
func (v *evidence) list() []detect.EventRef {
	if v.n == 0 {
		return nil
	}
	if v.n <= detect.MaxEvidence {
		out := make([]detect.EventRef, v.n)
		copy(out, v.refs[:v.n])
		return out
	}
	out := make([]detect.EventRef, 0, detect.MaxEvidence)
	out = append(out, v.refs[0])
	for k := v.n - 1 - ringSlots; k < v.n-1; k++ {
		out = append(out, v.refs[1+k%ringSlots])
	}
	return out
}

func (v *evidence) reset() { *v = evidence{} }

// tsRing remembers the last len(buf) receipt times.
type tsRing struct {
	buf  []time.Time
	head int
	n    int
}

func newTSRing(size int) tsRing { return tsRing{buf: make([]time.Time, size)} }

func (r *tsRing) push(t time.Time) {
	r.buf[r.head] = t
	r.head = (r.head + 1) % len(r.buf)
	if r.n < len(r.buf) {
		r.n++
	}
}

func (r *tsRing) full() bool { return r.n == len(r.buf) }

func (r *tsRing) oldest() time.Time { return r.buf[(r.head-r.n+len(r.buf))%len(r.buf)] }

func (r *tsRing) reset() { r.head, r.n = 0, 0 }

// pairKey is a (source, subject) key without string concatenation.
type pairKey struct{ a, b string }

// addrKey normalizes an address for use as a map key.
func addrKey(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

func addrText(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return addrKey(a).String()
}

var builtinPrivileged = []string{"root", "admin", "administrator", "root@pam"}

func attr(e *event.Event, key string) (string, bool) {
	for _, a := range e.Attrs {
		if a.Key == key {
			return a.Value, true
		}
	}
	return "", false
}

func attrTrue(e *event.Event, key string) bool {
	v, ok := attr(e, key)
	return ok && strings.EqualFold(v, "true")
}

func groupKey(a, b string) string { return a + "|" + b }

// MaxRepeatWeight caps how many attempts one event can stand for.
const MaxRepeatWeight = 100

// weight is how many sign-in attempts e stands for. Parsers that unwrap
// rsyslog's "message repeated N times: [ MSG ]" set Attr repeat=N; that one
// line stands for N occurrences of MSG (the first one was logged on its own
// line before it). The value is untrusted, so anything that is not 1..7
// plain digits counts as 1 and larger counts are capped at MaxRepeatWeight.
func weight(e *event.Event) int {
	v, ok := attr(e, "repeat")
	if !ok || len(v) == 0 || len(v) > 7 {
		return 1
	}
	n := 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < '0' || c > '9' {
			return 1
		}
		n = n*10 + int(c-'0')
	}
	switch {
	case n < 1:
		return 1
	case n > MaxRepeatWeight:
		return MaxRepeatWeight
	}
	return n
}
