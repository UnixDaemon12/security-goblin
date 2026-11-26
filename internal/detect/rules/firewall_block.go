package rules

import (
	"net/netip"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// firewall.repeated_block parameters.
const (
	FirewallBlockID        = "firewall.repeated_block"
	FirewallBlockThreshold = 50
	FirewallBlockWindow    = 5 * time.Minute
	FirewallBlockCooldown  = 5 * time.Minute
	FirewallBlockCapacity  = 4096
	// FirewallBlockRevision 2: eviction below threshold at capacity and
	// clock rebase (as auth.failure_burst revision 3).
	FirewallBlockRevision = 2
)

// FirewallBlock fires when one remote address has at least
// FirewallBlockThreshold blocked packets within FirewallBlockWindow (any
// source), at most once per FirewallBlockCooldown. Pass decisions are ignored.
//
// Not guaranteed: blocked traffic is often background internet noise; this is
// scan-like activity, not an intrusion. Addresses may be spoofed for
// connectionless protocols.
type FirewallBlock struct {
	clk clock
	t   burstTracker[netip.Addr]
}

func NewFirewallBlock() *FirewallBlock {
	return &FirewallBlock{t: newBurstTracker[netip.Addr](burstConfig{
		threshold: FirewallBlockThreshold, window: FirewallBlockWindow,
		cooldown: FirewallBlockCooldown, capacity: FirewallBlockCapacity,
	})}
}

func (r *FirewallBlock) ID() string       { return FirewallBlockID }
func (r *FirewallBlock) Revision() uint16 { return FirewallBlockRevision }
func (r *FirewallBlock) Describe() string {
	return "Fifty or more blocked connections from one address within five minutes (scan-like)."
}

func (r *FirewallBlock) Observe(e *event.Event) []detect.Finding {
	if e.Kind != event.FirewallPacket || e.Action != event.ActionBlock || !e.RemoteAddr.IsValid() {
		return nil
	}
	now := r.clk.at(e.Received)
	a := addrKey(e.RemoteAddr)
	st, fire := r.t.observe(a, e, now)
	if !fire {
		return nil
	}
	s := a.String()
	f := detect.Finding{
		RuleID: FirewallBlockID, Revision: FirewallBlockRevision, Severity: detect.SevLow, Confidence: detect.ConfMedium,
		GroupKey: s, Title: "Repeated blocked connections from one address",
		At: now, Source: e.Source, RemoteAddr: s, Count: st.count, Evidence: st.ev.list(),
	}
	st.consume()
	return []detect.Finding{f}
}

func (r *FirewallBlock) Tick(now time.Time) []detect.Finding {
	r.t.tick(&r.clk, now)
	return nil
}

func (r *FirewallBlock) Stats() detect.RuleStats { return r.t.stats(&r.clk, FirewallBlockCapacity) }
