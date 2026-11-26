package rules

import (
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// account.privilege_change parameters.
const (
	PrivilegeChangeID       = "account.privilege_change"
	PrivilegeChangeCooldown = 5 * time.Minute
	PrivilegeChangeCapacity = 4096
	// PrivilegeChangeRevision 2: the group key carries the class, so a
	// privileged (high) change never joins an incident opened by a medium
	// one; idle keys are evicted at capacity; clock rebase on Tick.
	PrivilegeChangeRevision = 2
)

type pcClass uint8

const (
	pcAccount    pcClass = iota // account or credential change
	pcPrivileged                // ... marked privileged=true
	pcSudoDenied                // privilege elevation refused: not in sudoers
)

type pcKey struct {
	class           pcClass
	source, subject string
}

var pcFixed = [...]struct {
	sev   detect.Severity
	title string
}{
	pcAccount:    {detect.SevMedium, "Account or credential changed"},
	pcPrivileged: {detect.SevHigh, "Privileged account or credential changed"},
	pcSudoDenied: {detect.SevMedium, "Privilege elevation refused (not in sudoers)"},
}

// pcClassKey is the class part of the group key (fixed text).
var pcClassKey = [...]string{pcAccount: "account", pcPrivileged: "privileged", pcSudoDenied: "sudo_denied"}

// PrivilegeChange reports account and credential changes (High when the
// event carries privileged=true, otherwise Medium) and sudo refusals with
// reason not_in_sudoers (Medium). Group key source|subject|class (class is
// account, privileged or sudo_denied), so each class has its own incident
// and title and a High change never hides in a Medium incident. Per (class,
// source, subject) it emits on the first event, then at most once per
// PrivilegeChangeCooldown; events in between are carried in the count and
// evidence of the next finding (from the next event after the cooldown, or
// from Tick).
//
// Not guaranteed: legitimate administration matches too; the rule reports
// that a change was logged, not that it was unauthorized. Changes logged by
// sources without a parser for them are invisible.
type PrivilegeChange struct {
	clk clock
	rl  rateLimiter[pcKey]
}

func NewPrivilegeChange() *PrivilegeChange {
	return &PrivilegeChange{rl: newRateLimiter[pcKey](PrivilegeChangeCooldown, PrivilegeChangeCapacity)}
}

func (r *PrivilegeChange) ID() string       { return PrivilegeChangeID }
func (r *PrivilegeChange) Revision() uint16 { return PrivilegeChangeRevision }
func (r *PrivilegeChange) Describe() string {
	return "An account, role, key or password was changed, or a user was refused privilege elevation."
}

func (r *PrivilegeChange) Observe(e *event.Event) []detect.Finding {
	var c pcClass
	switch {
	case e.Kind == event.AccountChange || e.Kind == event.CredentialChange:
		c = pcAccount
		if attrTrue(e, "privileged") {
			c = pcPrivileged
		}
	case e.Kind == event.AuthPrivilege && e.Outcome == event.OutcomeFailure:
		if v, ok := attr(e, "reason"); !ok || v != "not_in_sudoers" {
			return nil
		}
		c = pcSudoDenied
	default:
		return nil
	}
	now := r.clk.at(e.Received)
	k := pcKey{c, e.Source, e.Subject}
	st, fire := r.rl.observe(k, e, now)
	var out []detect.Finding
	r.rl.takeEvicted(func(k pcKey, st *rlState) { out = append(out, r.finding(k, st)) })
	if !fire {
		return out
	}
	out = append(out, r.finding(k, st))
	st.consume()
	return out
}

func (r *PrivilegeChange) finding(k pcKey, st *rlState) detect.Finding {
	fx := pcFixed[k.class]
	return detect.Finding{
		RuleID: PrivilegeChangeID, Revision: PrivilegeChangeRevision, Severity: fx.sev, Confidence: detect.ConfHigh,
		GroupKey: groupKey(groupKey(k.source, k.subject), pcClassKey[k.class]), Title: fx.title,
		At: st.at, Source: k.source, Subject: k.subject, RemoteAddr: addrText(st.remote),
		Count: st.pending, Evidence: st.ev.list(),
	}
}

func (r *PrivilegeChange) Tick(now time.Time) []detect.Finding {
	var out []detect.Finding
	r.rl.tick(&r.clk, now, func(k pcKey, st *rlState) { out = append(out, r.finding(k, st)) })
	return out
}

func (r *PrivilegeChange) Stats() detect.RuleStats { return r.rl.stats(&r.clk) }
