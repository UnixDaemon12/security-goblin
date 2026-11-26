package main

// Glue between the serve command and the optional parts: the UI's status
// and hooks, the webhook notifier and the suite pairing provider.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/engine"
	"github.com/UnixDaemon12/security-goblin/internal/kit"
	"github.com/UnixDaemon12/security-goblin/internal/notify"
	"github.com/UnixDaemon12/security-goblin/internal/store"
	"github.com/UnixDaemon12/security-goblin/internal/suite"
	"github.com/UnixDaemon12/security-goblin/internal/suite/provider"
	"github.com/UnixDaemon12/security-goblin/internal/suite/views"
	"github.com/UnixDaemon12/security-goblin/internal/web"
)

// Suite pairing settings, validated by loadConfig into config.Suite,
// config.SuiteAllowed and config.UILockdown. Pairing is off unless
// AEGIS_SUITE=1.
const (
	envSuite             = "AEGIS_SUITE"
	envSuiteAllowedHosts = "AEGIS_SUITE_ALLOWED_HOSTS"
	envUILockdown        = "AEGIS_UI_LOCKDOWN"
)

// statusAdapter shows engine.Status to the web layer.
type statusAdapter struct{ eng *engine.Engine }

func (a statusAdapter) EngineStatus() web.EngineStatus { return webStatus(a.eng.Status()) }

// webStatus copies every engine field the web layer shows.
// TestWebStatusMapsEveryField fails when a web.EngineStatus field is left
// unset.
func webStatus(st engine.Status) web.EngineStatus {
	return web.EngineStatus{
		State: string(st.State), Reason: st.Reason,
		QueueDepth: st.QueueDepth, QueueCapacity: st.QueueCapacity, EventsPerSecond: st.EventsPerSecond,
		LastBatchAt: st.LastBatchAt, LastBatchLatency: st.LastBatchLatency, EndToEndLatency: st.EndToEndLatency,
		EventsCommitted: st.EventsCommitted, LostEvents: st.LostEvents, CommitErrors: st.CommitErrors,
		RejectedBatches: st.RejectedBatches, QuarantinedEvents: st.QuarantinedEvents,
		QuarantinedFindings: st.QuarantinedFindings, LostEvidenceRefs: st.LostEvidenceRefs,
		ClockRejected: st.ClockRejected, StateSaveFailures: st.StateSaveFailures, StateTooLarge: st.StateTooLarge,
		CountersDiscarded: st.CountersDiscarded,
		LastCommitError:   st.LastCommitError,
		IntakeDropped:     st.IntakeDropped, IntakeDroppedRecent: st.IntakeDroppedRecent,
		RefusedWhileFull: st.RefusedWhileFull, CountersWhileFull: st.CountersWhileFull, Backpressure: st.Backpressure,
		WarmupEvents: st.WarmupEvents, WarmupDuration: st.WarmupDuration, WarmupTruncated: st.WarmupTruncated,
		RulePanics: st.RulePanics, InvalidFindings: st.InvalidFindings,
		QueueBytes: st.QueueBytes, QueueBytesCapacity: st.QueueBytesCapacity, RefusedBytes: st.RefusedBytes,
		IntakeDeferred: st.IntakeDeferred, ClockSteps: st.ClockSteps, ClockStepped: st.ClockStepped,
		StateSavesSkipped: st.StateSavesSkipped, ParserPanics: st.ParserPanics, UncertainCommits: st.UncertainCommits,
		LostFindings: st.LostFindings, RuleDropped: st.RuleDropped, RuleEvicted: st.RuleEvicted,
		LostAtStopFull: st.LostAtStopFull, LostFindingsAtStopFull: st.LostFindingsAtStopFull,
		RuleClockRebased: st.RuleClockRebased, RuleCapacity: st.RuleCapacity,
		RuleFailure: st.RuleFailure, FindingsWhileFull: st.FindingsWhileFull,
		Storage:           st.Storage,
		FindingsCoalesced: st.FindingsCoalesced, HeldBatches: st.HeldBatches, HeldBytes: st.HeldBytes,
		RuleEvictedActive: st.RuleEvictedActive, Rules: webRules(st.Rules),
	}
}

// webRules copies each rule's capacity view.
func webRules(rs []engine.RuleStatus) []web.RuleStatus {
	out := make([]web.RuleStatus, len(rs))
	for i, r := range rs {
		out[i] = web.RuleStatus{ID: r.ID, Revision: r.Revision, RuleStats: r.RuleStats}
	}
	return out
}

// backupNowGate, when set (tests only), runs at the start of backupNow with
// its context, so a test can hold a backup open across shutdown.
var backupNowGate func(ctx context.Context)

// backupNow writes a checked backup pair (writeBackupPair) into
// <data>/backups, named by web.NextBackupName. Stale partial files of an
// interrupted backup are removed first; the web layer runs one backup at a
// time.
func (s *server) backupNow(ctx context.Context) (web.BackupResult, error) {
	if backupNowGate != nil {
		backupNowGate(ctx)
	}
	dir := filepath.Join(s.cfg.DataDir, "backups")
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return web.BackupResult{}, fmt.Errorf("backup directory: %w", err)
	}
	if n, err := web.CleanStaleBackups(dir); err != nil {
		s.log.Warn("removing partial files of an earlier backup failed", "removed", n)
	} else if n > 0 {
		s.log.Info("removed partial files of an interrupted backup", "removed", n)
	}
	name, err := web.NextBackupName(dir, time.Now())
	if err != nil {
		return web.BackupResult{}, err
	}
	key := s.vkey
	res, err := writeBackupPair(ctx, s.cfg.DataDir, filepath.Join(dir, name), &key,
		func(ctx context.Context, dest string) (store.BackupInfo, error) {
			return store.BackupInfo{}, s.st.Backup(ctx, dest)
		})
	if err != nil {
		return web.BackupResult{}, err
	}
	return web.BackupResult{Path: res.DB, VaultPath: res.Vault, Checked: true}, nil
}

// startNotifier starts the webhook notifier. It is always constructed (an
// unset notify.url keeps it disabled) so the UI's test button and status work.
// With an engine it also announces the engine's full/degraded state and
// recovery (notify health events).
func (s *server) startNotifier() error {
	cfg := notify.Config{Store: s.st, Secrets: s.vault}
	if s.eng != nil {
		cfg.Health = engineHealth{s.eng}
	}
	n, err := notify.New(cfg)
	if err != nil {
		return fmt.Errorf("notifier: %w", err)
	}
	s.notifier = n
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := n.Run(s.ctx); err != nil && !errors.Is(err, context.Canceled) {
			s.log.Warn("notifier stopped", "class", errClass(err))
		}
	}()
	return nil
}

// engineHealth shows the engine's state and fixed-vocabulary reason to the
// notifier's health events.
type engineHealth struct{ eng *engine.Engine }

func (h engineHealth) HealthState() (string, string) {
	st := h.eng.Status()
	return string(st.State), st.Reason
}

// startSuite builds the pairing provider when AEGIS_SUITE=1. A failure is
// logged once and pairing stays off; the rest of the service runs.
func (s *server) startSuite(cert *web.CertReloader, proxies []netip.Prefix) {
	if !s.cfg.Suite {
		return
	}
	var served func(string) (kit.TLSIdentity, bool)
	if cert != nil {
		served = func(name string) (kit.TLSIdentity, bool) {
			c, err := cert.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
			if err != nil || c == nil || len(c.Certificate) == 0 {
				return kit.TLSIdentity{}, false
			}
			leaf, err := x509.ParseCertificate(c.Certificate[0])
			if err != nil {
				return kit.TLSIdentity{}, false
			}
			return kit.TLSOfCert(leaf), true
		}
	}
	svc, err := suite.New(suite.Config{
		Secrets: s.vault, Settings: s.st, Version: version,
		Summary: views.SummaryFunc(s.securitySummary),
		Allowed: s.cfg.SuiteAllowed, TrustedProxies: proxies, ServedSPKI: served,
		Lockdown: s.cfg.UILockdown, Audit: suiteAuditor{s}, Started: time.Now(),
	})
	if err != nil {
		s.log.Warn("suite pairing is off: the provider could not start", "error", err.Error())
		return
	}
	s.suite = svc
	s.log.Info("suite pairing provider is on")
}

// suiteAuditor writes provider audit records to the store's audit log with
// fixed vocabulary; names and fingerprints are the consumer's public data.
type suiteAuditor struct{ s *server }

func (a suiteAuditor) Audit(e provider.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	writeSuiteAudit(ctx, a.s.st, e, func(err error) { a.s.log.Warn("suite audit write failed", "class", errClass(err)) })
}

// Bounds of the suite audit rows. auditDetailMax is store.Audit's Detail
// limit; auditAddrRows caps the per-address rows of one pre-trust record
// (the provider lists at most Limits.Refused, 32 by default).
const (
	auditDetailMax = 256
	auditAddrRows  = 64
)

// writeSuiteAudit writes one provider audit record, and for a record
// that raises Needs you a second row the pairing page lists
// (web.AuditPairingNeedsYou, Detail the provider's fixed sentence).
//
// Detail is a fixed format of space-separated key=value fields, at most
// auditDetailMax bytes, so no count the provider carries is lost:
//
//	reason=<word> name="<quoted name>"   when the record has them
//	lost=<n>                             audit-dropped: records lost
//	accepted=<n> <reason>=<n>... others=<n>
//	                                     pair-day: accepted and refused
//	                                     requests; reasons that do not fit
//	                                     are summed into others
//	addresses=<n> more=<n> refused=<n>   pretrust-refused summary row; then
//	                                     one row per listed address, Addr
//	                                     set and Detail refused=<n>, at
//	                                     most auditAddrRows (the rest are
//	                                     added to more)
func writeSuiteAudit(ctx context.Context, st store.Store, e provider.Event, warn func(error)) {
	target := e.Pair
	if target == "" {
		target = e.Fingerprint
	}
	write := func(action, addr, detail string) {
		if err := st.Audit(ctx, store.AuditEntry{At: e.At, Actor: "suite", Addr: addr,
			Action: action, Target: target, Detail: detail}); err != nil {
			warn(err)
		}
	}
	action := "suite." + e.Kind
	if e.Kind == provider.KindPreTrustRefused {
		listed := min(len(e.Counts), auditAddrRows)
		more, refused := e.Overflow+len(e.Counts)-listed, 0
		for _, c := range e.Counts[:listed] {
			refused += c.Refused
		}
		write(action, e.Addr, suiteDetail(e, fmt.Sprintf("addresses=%d more=%d refused=%d", listed, more, refused)))
		for _, c := range e.Counts[:listed] {
			write(action, c.Addr, "refused="+strconv.Itoa(c.Refused))
		}
	} else {
		write(action, e.Addr, suiteDetail(e, ""))
	}
	if e.NeedsYou == "" {
		return
	}
	write(web.AuditPairingNeedsYou, e.Addr, e.NeedsYou)
}

// suiteDetail builds a record's Detail (see writeSuiteAudit), never more
// than auditDetailMax bytes.
func suiteDetail(e provider.Event, counts string) string {
	var fields []string
	if e.Reason != "" {
		fields = append(fields, "reason="+auditWord(e.Reason))
	}
	if e.Name != "" {
		fields = append(fields, "name="+strconv.Quote(e.Name))
	}
	if counts != "" {
		fields = append(fields, counts)
	}
	switch e.Kind {
	case provider.KindAuditDropped:
		fields = append(fields, "lost="+strconv.Itoa(e.Overflow))
	case provider.KindPairDay:
		fields = append(fields, "accepted="+strconv.Itoa(e.Accepted))
		keys := make([]string, 0, len(e.RefusedBy))
		for k := range e.RefusedBy {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			fields = append(fields, auditWord(k)+"="+strconv.Itoa(e.RefusedBy[k]))
		}
	}
	return fitDetail(fields, e)
}

// fitDetail joins fields within auditDetailMax. For a pair-day record the
// refusal fields that do not fit are summed into a final others=<n>, so
// the total survives; any other field that does not fit is dropped and
// counted in a final dropped=<n>.
func fitDetail(fields []string, e provider.Event) string {
	const reserve = len(" others=") + 20 + len(" dropped=") + 20 // room for both summary fields
	var b strings.Builder
	others, dropped := 0, 0
	for _, f := range fields {
		if b.Len()+1+len(f) <= auditDetailMax-reserve {
			if b.Len() > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(f)
			continue
		}
		if k, v, ok := strings.Cut(f, "="); ok && e.Kind == provider.KindPairDay && k != "accepted" {
			if n, err := strconv.Atoi(v); err == nil {
				others += n
				continue
			}
		}
		dropped++
	}
	if others > 0 {
		fmt.Fprintf(&b, " others=%d", others)
	}
	if dropped > 0 {
		fmt.Fprintf(&b, " dropped=%d", dropped)
	}
	return strings.TrimPrefix(b.String(), " ") // at most auditDetailMax by the reserve
}

// auditWord keeps a provider code to letters, digits, '.', '_' and '-',
// at most 32 bytes; anything else becomes '_'.
func auditWord(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	b := []byte(s)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			b[i] = '_'
		}
	}
	return string(b)
}

// securitySummary computes the security-summary view over the store.
// Coverage is complete only when every enabled source is fresh; any source
// whose freshness cannot be judged makes it unknown, never complete.
func (s *server) securitySummary(ctx context.Context) (views.SummaryInput, error) {
	now := time.Now().UTC()
	in := views.SummaryInput{AsOf: now, Coverage: views.CoverageUnknown}
	if s.eng != nil { // unset Engine lowers coverage to unknown (fail closed)
		in.Engine = views.EngineState(s.eng.Status().State)
	}
	// One exact count: open is status open only, acknowledged its own
	// status, so no incident is counted twice and none is left out.
	counts, err := s.st.SummaryCounts(ctx)
	if err != nil {
		return in, err
	}
	sev := func(c [detect.SevCritical + 1]int64, v detect.Severity) uint64 { return uint64(max(c[v], 0)) }
	in.Open = views.SeverityCounts{
		Critical: sev(counts.Open, detect.SevCritical), High: sev(counts.Open, detect.SevHigh),
		Medium: sev(counts.Open, detect.SevMedium), Low: sev(counts.Open, detect.SevLow), Info: sev(counts.Open, detect.SevInfo),
	}
	for v := detect.SevInfo; v <= detect.SevCritical; v++ {
		in.Acknowledged += sev(counts.Acknowledged, v)
	}
	newest, err := s.st.ListIncidents(ctx, store.IncidentFilter{Status: []store.Status{store.StatusOpen}, Limit: 1, IncludeSnoozed: true})
	if err != nil {
		return in, err
	}
	if len(newest) == 1 {
		in.NewestOpenAt = newest[0].Opened
	}
	srcs, err := s.st.ListSources(ctx)
	if err != nil {
		return in, err
	}
	stats, err := s.st.SourceStats(ctx)
	if err != nil {
		return in, err
	}
	last := make(map[string]time.Time, len(stats))
	for _, st := range stats {
		last[st.Source] = st.LastReceipt
	}
	enabled, fresh, unknown := 0, 0, 0
	for _, src := range srcs {
		if !src.Enabled {
			continue
		}
		enabled++
		switch web.Freshness(src, last[src.ID], now) {
		case web.FreshOK:
			in.Sources.Fresh++
			fresh++
		case web.FreshStale:
			in.Sources.Stale++
		case web.FreshSilent:
			in.Sources.Silent++
		case web.FreshNever:
			in.Sources.NeverSeen++
		default:
			unknown++
		}
	}
	switch {
	case enabled == 0 || unknown > 0:
		in.Coverage = views.CoverageUnknown
	case fresh == enabled:
		in.Coverage = views.CoverageComplete
	default:
		in.Coverage = views.CoveragePartial
	}
	return in, nil
}
