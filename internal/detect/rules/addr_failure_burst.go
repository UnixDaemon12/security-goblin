package rules

import (
	"errors"
	"net/netip"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// auth.addr_failure_burst parameters. The threshold is a documented default
// an admin can change (Options.AddrBurstThreshold); the window, cooldown and
// capacity are fixed.
const (
	AddrBurstID               = "auth.addr_failure_burst"
	AddrBurstDefaultThreshold = 20
	AddrBurstMinThreshold     = 5
	// AddrBurstMaxThreshold bounds memory: each tracked address keeps one
	// receipt time per threshold step (at most 4096 x 100 x 24 bytes).
	AddrBurstMaxThreshold = 100
	AddrBurstWindow       = 10 * time.Minute
	AddrBurstCooldown     = 15 * time.Minute
	AddrBurstCapacity     = 4096
	AddrBurstRevision     = 1
)

var errAddrBurstThreshold = errors.New("rules: auth.addr_failure_burst threshold outside 5..100")

// AddrFailureBurst fires when one remote address has at least the threshold
// (default AddrBurstDefaultThreshold) failed sign-ins within AddrBurstWindow,
// across every source and account, failures without an account name
// included, then at most once per AddrBurstCooldown while failures continue.
// It covers what auth.failure_burst (one account on one source) and
// auth.spray (four or more accounts) do not: one address hammering one
// account across many hosts, or sending failures with no user name.
//
// A failure carrying Attr repeat=N counts as N (at most MaxRepeatWeight).
//
// Capacity: AddrBurstCapacity tracked addresses; at capacity the least
// recently seen address below the threshold is forgotten to admit a new one
// (see keyMap; RuleStats.Evicted), with the same per-source fair share and
// expiry order as the other burst rules.
//
// Not guaranteed: failures without a remote address are not tracked; a
// shared NAT address can look like one attacker; Count is the failures since
// the previous finding in a chain whose gaps are at most one window.
type AddrFailureBurst struct {
	clk clock
	t   burstTracker[netip.Addr]
}

// NewAddrFailureBurst returns the rule with the given threshold; 0 or a
// value outside [AddrBurstMinThreshold, AddrBurstMaxThreshold] uses the
// default (callers validate with ValidateOptions first).
func NewAddrFailureBurst(threshold int) *AddrFailureBurst {
	if threshold < AddrBurstMinThreshold || threshold > AddrBurstMaxThreshold {
		threshold = AddrBurstDefaultThreshold
	}
	return &AddrFailureBurst{t: newBurstTracker[netip.Addr](burstConfig{
		threshold: threshold, window: AddrBurstWindow,
		cooldown: AddrBurstCooldown, capacity: AddrBurstCapacity,
	})}
}

func (r *AddrFailureBurst) ID() string       { return AddrBurstID }
func (r *AddrFailureBurst) Revision() uint16 { return AddrBurstRevision }
func (r *AddrFailureBurst) Describe() string {
	return "Many failed sign-ins from one address within ten minutes, across all sources and accounts."
}

func (r *AddrFailureBurst) Observe(e *event.Event) []detect.Finding {
	if e.Kind != event.AuthAttempt || e.Outcome != event.OutcomeFailure || !e.RemoteAddr.IsValid() {
		return nil
	}
	now := r.clk.at(e.Received)
	a := addrKey(e.RemoteAddr)
	st, fire := r.t.observeN(a, e, now, weight(e))
	if !fire {
		return nil
	}
	src := st.src
	if st.mixed {
		src = ""
	}
	s := a.String()
	f := detect.Finding{
		RuleID: AddrBurstID, Revision: AddrBurstRevision, Severity: detect.SevMedium, Confidence: detect.ConfMedium,
		GroupKey: s, Title: "Repeated failed sign-ins from one address",
		At: now, Source: src, RemoteAddr: s, Count: st.count, Evidence: st.ev.list(),
	}
	st.consume()
	return []detect.Finding{f}
}

func (r *AddrFailureBurst) Tick(now time.Time) []detect.Finding {
	r.t.tick(&r.clk, now)
	return nil
}

func (r *AddrFailureBurst) Stats() detect.RuleStats { return r.t.stats(&r.clk, AddrBurstCapacity) }
