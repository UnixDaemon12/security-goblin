package main

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// "aegis evidence-policy": show or change how much evidence each incident
// keeps protected and how repeated findings coalesce (store.EvidencePolicy).
// Like size-policy it works offline: it takes the database lock and
// refuses while aegis serve runs, and it never creates a database. The
// AEGIS_EVIDENCE_* and AEGIS_FINDING_* variables, when set, apply the same
// change at each start of the server.
//
//	aegis evidence-policy [show]                     print the policy in force
//	aegis evidence-policy set NAME=VALUE...          change some or all of it
//	aegis evidence-policy default                    go back to the defaults
//
// NAME is keep-first, keep-last (events, 16 to 65536, default 256 each),
// cooldown (a duration of whole seconds, 1m to 24h, default 10m),
// max-rows (finding rows per incident, 16 to 100000, default 500) or share
// (the global evidence share: percent of the maximum database size that
// incident evidence may take before size retention trims the middle
// evidence of the largest incidents, 10 to 90, default 50). The bounds keep
// protected evidence bounded; they are not configurable. Every change is
// saved with its audit row in one transaction (auditedChange): evidence_policy.change with
// the policy detail, or share_pct=<n>,via=<cli|env> for the share.

const evidencePolicyUsage = `usage: aegis evidence-policy [show]
       aegis evidence-policy set [keep-first=N] [keep-last=N] [cooldown=D] [max-rows=N] [share=PCT]
       aegis evidence-policy default
Works only while aegis serve is stopped. keep-first and keep-last are 16 to
65536 events (default 256 each), cooldown is 1m to 24h in whole seconds
(default 10m), max-rows is 16 to 100000 (default 500), share is 10 to 90
percent of the maximum database size (default 50).
`

// auditEvidencePolicyChange is the audit action of an evidence policy
// change, from this command and from the AEGIS_EVIDENCE_* / AEGIS_FINDING_*
// variables at start-up; the detail's via field tells them apart.
const auditEvidencePolicyChange = "evidence_policy.change"

// evidencePolicyAuditDetail is the audit detail of an evidence policy
// change: keep_first=<n>,keep_last=<n>,cooldown_s=<n>,max_rows=<n>,via=<cli|env>.
func evidencePolicyAuditDetail(p store.EvidencePolicy, via string) string {
	return "keep_first=" + strconv.Itoa(p.KeepFirst) + ",keep_last=" + strconv.Itoa(p.KeepLast) +
		",cooldown_s=" + strconv.FormatInt(int64(p.FindingCooldown/time.Second), 10) +
		",max_rows=" + strconv.Itoa(p.MaxFindingRows) + ",via=" + via
}

// evidenceShareAuditDetail is the audit detail of a global evidence share
// change: share_pct=<n>,via=<cli|env>.
func evidenceShareAuditDetail(pct int, via string) string {
	return "share_pct=" + strconv.Itoa(pct) + ",via=" + via
}

// checkEvidencePolicy is the command that shows the stored evidence policy
// and share (named when a change's outcome is unknown).
const checkEvidencePolicy = "aegis evidence-policy show"

// evidenceWriter is what the evidence changes need from the store.
type evidenceWriter interface {
	auditWriter
	EvidencePolicy(ctx context.Context) (store.EvidencePolicy, error)
	SetEvidencePolicyAudited(ctx context.Context, p store.EvidencePolicy, e store.AuditEntry) error
	EvidenceSharePct(ctx context.Context) (int, error)
	SetEvidenceSharePctAudited(ctx context.Context, pct int, e store.AuditEntry) error
}

// applyEvidenceChange applies v (set fields only) to the stored policy and
// share. Each part that really changes is saved with its audit row in one
// transaction (auditedChange);
// a part already in force writes nothing. It reports whether anything
// changed.
func applyEvidenceChange(ctx context.Context, st evidenceWriter, v evidenceEnv, via string) (bool, error) {
	changed := false
	if v.policySet() {
		p, err := st.EvidencePolicy(ctx)
		if err != nil {
			return false, fmt.Errorf("evidence policy: %w", err)
		}
		if np := v.apply(p); np != p {
			if err := auditedChange(ctx, st, auditEvidencePolicyChange, evidencePolicyAuditDetail(np, via), checkEvidencePolicy,
				func(e store.AuditEntry) error { return st.SetEvidencePolicyAudited(ctx, np, e) }); err != nil {
				return false, fmt.Errorf("saving the evidence policy: %w", err)
			}
			changed = true
		}
	}
	if v.SharePct != 0 {
		cur, err := st.EvidenceSharePct(ctx)
		if err != nil {
			return changed, fmt.Errorf("evidence share: %w", err)
		}
		if cur != v.SharePct {
			if err := auditedChange(ctx, st, auditEvidencePolicyChange, evidenceShareAuditDetail(v.SharePct, via), checkEvidencePolicy,
				func(e store.AuditEntry) error { return st.SetEvidenceSharePctAudited(ctx, v.SharePct, e) }); err != nil {
				return changed, fmt.Errorf("saving the evidence share: %w", err)
			}
			changed = true
		}
	}
	return changed, nil
}

func init() { subcommands["evidence-policy"] = cmdEvidencePolicy }

func cmdEvidencePolicy(ctx context.Context, args []string, cio cliIO) error {
	usage := func() error {
		_, _ = io.WriteString(cio.errOut, evidencePolicyUsage)
		return errSubUsage
	}
	var change *evidenceEnv
	switch {
	case len(args) == 0 || (len(args) == 1 && args[0] == "show"):
	case len(args) == 1 && args[0] == "default":
		d := store.DefaultEvidencePolicy
		change = &evidenceEnv{KeepFirst: d.KeepFirst, KeepLast: d.KeepLast, MaxRows: d.MaxFindingRows,
			Cooldown: d.FindingCooldown, SharePct: store.DefaultEvidenceSharePct}
	case len(args) >= 2 && len(args) <= 6 && args[0] == "set":
		v, ok := parseEvidenceSet(args[1:])
		if !ok {
			return usage()
		}
		change = &v
	default:
		return usage()
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	st, err := openOffline(ctx, cio)
	if err != nil {
		return err
	}
	defer st.Close()
	if change != nil {
		if _, err := applyEvidenceChange(ctx, st, *change, "cli"); err != nil {
			return err
		}
	}
	p, err := st.EvidencePolicy(ctx)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	share, err := st.EvidenceSharePct(ctx)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	_, err = fmt.Fprintf(cio.out, "evidence policy: keep first %d, keep last %d, finding cooldown %s, max finding rows %d\n"+
		"evidence share: %d%% of the maximum database size\n",
		p.KeepFirst, p.KeepLast, p.FindingCooldown, p.MaxFindingRows, share)
	return err
}

// parseEvidenceSet reads NAME=VALUE arguments, each name at most once,
// with the bounds of the environment variables.
func parseEvidenceSet(args []string) (evidenceEnv, bool) {
	var v evidenceEnv
	seen := map[string]bool{}
	for _, a := range args {
		name, val, ok := strings.Cut(a, "=")
		if !ok || val == "" || seen[name] {
			return v, false
		}
		seen[name] = true
		var err error
		switch name {
		case "keep-first":
			v.KeepFirst, err = boundedInt(name, val, store.MinEvidenceKeep, store.MaxEvidenceKeep, store.DefaultEvidencePolicy.KeepFirst)
		case "keep-last":
			v.KeepLast, err = boundedInt(name, val, store.MinEvidenceKeep, store.MaxEvidenceKeep, store.DefaultEvidencePolicy.KeepLast)
		case "max-rows":
			v.MaxRows, err = boundedInt(name, val, store.MinFindingRows, store.MaxFindingRows, store.DefaultEvidencePolicy.MaxFindingRows)
		case "cooldown":
			v.Cooldown, err = cooldown(name, val)
		case "share":
			v.SharePct, err = boundedInt(name, val, store.MinEvidenceSharePct, store.MaxEvidenceSharePct, store.DefaultEvidenceSharePct)
		default:
			return v, false
		}
		if err != nil {
			return v, false
		}
	}
	return v, v.isSet()
}
