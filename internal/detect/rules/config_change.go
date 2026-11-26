package rules

import (
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// config.change parameters.
const (
	ConfigChangeID       = "config.change"
	ConfigChangeCooldown = 10 * time.Minute
	ConfigChangeCapacity = 4096
	// ConfigChangeRevision 2: idle keys are evicted at capacity and a
	// far-future clock is rebased on Tick (pending changes are reported).
	ConfigChangeRevision = 2
)

// ConfigChange reports configuration changes, at most one finding per source
// per ConfigChangeCooldown. Changes in between are carried in the count and
// evidence of the next finding (from the next change after the cooldown, or
// from Tick). Group key is the source.
//
// Not guaranteed: most changes are legitimate administration; the rule
// reports that a change was logged, not what changed or whether it was
// authorized.
type ConfigChange struct {
	clk clock
	rl  rateLimiter[string]
}

func NewConfigChange() *ConfigChange {
	return &ConfigChange{rl: newRateLimiter[string](ConfigChangeCooldown, ConfigChangeCapacity)}
}

func (r *ConfigChange) ID() string       { return ConfigChangeID }
func (r *ConfigChange) Revision() uint16 { return ConfigChangeRevision }
func (r *ConfigChange) Describe() string {
	return "A device or system configuration change was logged (at most one finding per source every ten minutes)."
}

func (r *ConfigChange) Observe(e *event.Event) []detect.Finding {
	if e.Kind != event.ConfigChange {
		return nil
	}
	now := r.clk.at(e.Received)
	st, fire := r.rl.observe(e.Source, e, now)
	var out []detect.Finding
	r.rl.takeEvicted(func(k string, st *rlState) { out = append(out, configFinding(k, st)) })
	if !fire {
		return out
	}
	out = append(out, configFinding(e.Source, st))
	st.consume()
	return out
}

func configFinding(src string, st *rlState) detect.Finding {
	return detect.Finding{
		RuleID: ConfigChangeID, Revision: ConfigChangeRevision, Severity: detect.SevLow, Confidence: detect.ConfHigh,
		GroupKey: src, Title: "Configuration changed",
		At: st.at, Source: src, Subject: st.subj, RemoteAddr: addrText(st.remote),
		Count: st.pending, Evidence: st.ev.list(),
	}
}

func (r *ConfigChange) Tick(now time.Time) []detect.Finding {
	var out []detect.Finding
	r.rl.tick(&r.clk, now, func(k string, st *rlState) { out = append(out, configFinding(k, st)) })
	return out
}

func (r *ConfigChange) Stats() detect.RuleStats { return r.rl.stats(&r.clk) }
