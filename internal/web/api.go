package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// The machine API (v1): read-only views behind scoped tokens. Every
// response is JSON with "api":"v1" and snake_case field names that only
// grow, never change meaning. Responses carry no secrets, token hashes, raw
// log text, notes or evidence lines.

const apiVersion = "v1"

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		plain(w, http.StatusInternalServerError, "cannot encode the answer")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

type summaryJSON struct {
	API  string         `json:"api"`
	Open map[string]int `json:"open"`
}

func (s *Server) apiIncidentSummary(w http.ResponseWriter, r *http.Request, _ *Ctx) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	counts, err := s.st.CountOpen(ctx)
	if err != nil {
		plain(w, http.StatusServiceUnavailable, msgStore)
		return
	}
	out := summaryJSON{API: apiVersion, Open: map[string]int{}}
	for sev := detect.SevInfo; sev <= detect.SevCritical; sev++ {
		out.Open[sev.String()] = counts[sev]
	}
	writeJSON(w, http.StatusOK, out)
}

type incidentJSON struct {
	API        string     `json:"api,omitempty"`
	ID         int64      `json:"id"`
	RuleID     string     `json:"rule_id"`
	Title      string     `json:"title"`
	Severity   string     `json:"severity"`
	Confidence string     `json:"confidence"`
	Status     string     `json:"status"`
	Opened     time.Time  `json:"opened"`
	LastSeen   time.Time  `json:"last_seen"`
	Findings   int        `json:"findings"`
	Events     int        `json:"events"`
	Source     string     `json:"source,omitempty"`
	Subject    string     `json:"subject,omitempty"`
	RemoteAddr string     `json:"remote_addr,omitempty"`
	Snoozed    *time.Time `json:"snoozed_until,omitempty"`
	// PrunedEvidence counts events size-based retention deleted before the
	// findings citing them were stored. ReleasedEvidence counts evidence
	// events no longer protected (evidence budgets); they stay in event
	// search until retention deletes them. Findings
	// counts coalesced repeats too; findings_list holds recorded rows only.
	// Events counts every evidence event ever linked.
	PrunedEvidence   int `json:"pruned_evidence"`
	ReleasedEvidence int `json:"released_evidence"`
	// Flood is true for a source's incident flood incident: findings that
	// would have opened new incidents past the rule's hourly rate for one
	// source were folded into it. FoldedGroups is the distinct groups it
	// folded (4096 means at least that many), FoldedFindings the findings,
	// and AddrOverflow the findings from addresses beyond the 256 that get
	// their own finding row (counted, not listed).
	Flood          bool `json:"flood"`
	FoldedGroups   int  `json:"folded_groups"`
	FoldedFindings int  `json:"folded_findings"`
	AddrOverflow   int  `json:"addr_overflow"`
	// NewSinceAck counts findings that joined the incident after it was
	// acknowledged (any status change resets it).
	NewSinceAck int `json:"new_since_ack"`
	// Findings is set on the single-incident view only.
	FindingsList []findingJSON `json:"findings_list,omitempty"`
}

type findingJSON struct {
	RuleID     string    `json:"rule_id"`
	Revision   uint16    `json:"revision"`
	Severity   string    `json:"severity"`
	Confidence string    `json:"confidence"`
	Title      string    `json:"title"`
	At         time.Time `json:"at"`
	Count      int       `json:"count"`
	Source     string    `json:"source,omitempty"`
	Subject    string    `json:"subject,omitempty"`
	RemoteAddr string    `json:"remote_addr,omitempty"`
	Evidence   int       `json:"evidence_count"`
	// PrunedEvidence counts this finding's evidence events removed by
	// size-based retention before it was stored; ReleasedEvidence its
	// evidence events released from protection.
	PrunedEvidence   int `json:"pruned_evidence"`
	ReleasedEvidence int `json:"released_evidence"`
}

func (s *Server) incidentJSONOf(i store.IncidentSummary) incidentJSON {
	out := incidentJSON{ID: i.ID, RuleID: i.RuleID, Title: i.Title, Severity: i.Severity.String(),
		Confidence: i.Confidence.String(), Status: string(i.Status), Opened: i.Opened.UTC(), LastSeen: i.LastSeen.UTC(),
		Findings: i.Findings, Events: i.Events, Source: i.Source, Subject: i.Subject, RemoteAddr: i.RemoteAddr,
		PrunedEvidence: max(i.PrunedEvidence, 0), ReleasedEvidence: max(i.ReleasedEvidence, 0),
		Flood: i.Flood, FoldedGroups: max(i.FoldedGroups, 0), FoldedFindings: max(i.FoldedFindings, 0), AddrOverflow: max(i.AddrOverflow, 0), NewSinceAck: max(i.NewSinceAck, 0)}
	if !i.SnoozedUntil.IsZero() && s.now().Before(i.SnoozedUntil) {
		t := i.SnoozedUntil.UTC()
		out.Snoozed = &t
	}
	return out
}

func (s *Server) apiIncident(w http.ResponseWriter, r *http.Request, c *Ctx) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	inc, err := s.st.GetIncident(ctx, c.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		notFound(w)
		return
	case err != nil:
		plain(w, http.StatusServiceUnavailable, msgStore)
		return
	}
	out := s.incidentJSONOf(inc.IncidentSummary)
	out.API = apiVersion
	out.FindingsList = make([]findingJSON, 0, len(inc.FindingsList))
	for _, f := range inc.FindingsList {
		fd := f.Finding
		out.FindingsList = append(out.FindingsList, findingJSON{RuleID: fd.RuleID, Revision: fd.Revision, Severity: fd.Severity.String(),
			Confidence: fd.Confidence.String(), Title: fd.Title, At: fd.At.UTC(), Count: fd.Count, Source: fd.Source,
			Subject: fd.Subject, RemoteAddr: fd.RemoteAddr, Evidence: len(fd.Evidence), PrunedEvidence: max(f.PrunedEvidence, 0), ReleasedEvidence: max(f.ReleasedEvidence, 0)})
	}
	writeJSON(w, http.StatusOK, out)
}

type coverageJSON struct {
	Source      string     `json:"source"`
	State       string     `json:"state"` // fresh, stale, silent, never, unknown, disabled, unconfigured
	Type        string     `json:"type,omitempty"`
	Expected    int64      `json:"expected_every_seconds"`
	LastReceipt *time.Time `json:"last_receipt"` // null = never seen (unknown, not fine)
	Events24h   uint64     `json:"events_24h"`
	Parsed      uint64     `json:"parsed"`
	Unsupported uint64     `json:"unsupported"`
	Malformed   uint64     `json:"malformed"`
	Dropped     uint64     `json:"dropped"`
	Refused     uint64     `json:"refused"`
}

func (s *Server) apiCoverage(w http.ResponseWriter, r *http.Request, _ *Ctx) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	stats, err := s.st.SourceStats(ctx)
	if err != nil {
		plain(w, http.StatusServiceUnavailable, msgStore)
		return
	}
	srcs, err := s.st.ListSources(ctx)
	if err != nil {
		plain(w, http.StatusServiceUnavailable, msgStore)
		return
	}
	rows, sum := buildCoverage(srcs, stats, s.now())
	out := make([]coverageJSON, 0, len(stats)+len(rows))
	seen := map[string]bool{}
	for _, row := range rows {
		seen[row.ID] = true
		c := coverageJSON{Source: row.ID, State: row.State, Type: row.Type, Expected: int64(row.Expected / time.Second),
			Events24h: row.Events24h, Parsed: row.Totals.Parsed, Unsupported: row.Totals.Unsupported,
			Malformed: row.Totals.Malformed, Dropped: row.Totals.Dropped, Refused: row.Totals.Refused}
		if !row.Last.IsZero() {
			t := row.Last.UTC()
			c.LastReceipt = &t
		}
		out = append(out, c)
	}
	for _, st := range stats {
		if seen[st.Source] {
			continue
		}
		c := coverageJSON{Source: st.Source, State: "unconfigured", Events24h: st.Events24h, Parsed: st.Totals.Parsed,
			Unsupported: st.Totals.Unsupported, Malformed: st.Totals.Malformed, Dropped: st.Totals.Dropped, Refused: st.Totals.Refused}
		if !st.LastReceipt.IsZero() {
			t := st.LastReceipt.UTC()
			c.LastReceipt = &t
		}
		out = append(out, c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"api": apiVersion, "sources": out, "summary": map[string]int{
		"fresh": sum.Fresh, "stale": sum.Stale, "silent": sum.Silent, "never": sum.Never, "unknown": sum.Unknown,
		"disabled": sum.Disabled, "total": sum.Total}})
}

// apiBadQuery answers a refused query string with a fixed message.
func apiBadQuery(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"api": apiVersion, "error": "invalid query"})
}

func (s *Server) apiIncidents(w http.ResponseWriter, r *http.Request, _ *Ctx) {
	q := r.URL.Query()
	limit := incidentPageSize
	if v, err := oneParam(q, "limit"); err != nil {
		apiBadQuery(w)
		return
	} else if v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 || len(v) > 3 {
			apiBadQuery(w)
			return
		}
		limit = n
	}
	q.Del("limit")
	f, _, err := ParseIncidentQuery(q, limit)
	if err != nil {
		apiBadQuery(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	list, err := s.st.ListIncidents(ctx, f)
	if err != nil {
		plain(w, http.StatusServiceUnavailable, msgStore)
		return
	}
	out := struct {
		API        string         `json:"api"`
		Incidents  []incidentJSON `json:"incidents"`
		NextBefore *int64         `json:"next_before"`
	}{API: apiVersion, Incidents: make([]incidentJSON, 0, len(list))}
	for _, i := range list {
		out.Incidents = append(out.Incidents, s.incidentJSONOf(i))
	}
	if len(list) == limit && limit > 0 {
		id := list[len(list)-1].ID
		out.NextBefore = &id
	}
	writeJSON(w, http.StatusOK, out)
}

type attrJSON struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type eventJSON struct {
	ID            int64      `json:"id"`
	Source        string     `json:"source"`
	Kind          string     `json:"kind"`
	Outcome       string     `json:"outcome,omitempty"`
	Action        string     `json:"action,omitempty"`
	Observed      *time.Time `json:"observed"`
	Received      time.Time  `json:"received"`
	Host          string     `json:"host,omitempty"`
	App           string     `json:"app,omitempty"`
	Subject       string     `json:"subject,omitempty"`
	RemoteAddr    string     `json:"remote_addr,omitempty"`
	RemotePort    uint16     `json:"remote_port,omitempty"`
	LocalAddr     string     `json:"local_addr,omitempty"`
	LocalPort     uint16     `json:"local_port,omitempty"`
	Protocol      string     `json:"protocol,omitempty"`
	Parser        string     `json:"parser"`
	ParserVersion uint16     `json:"parser_version"`
	Attrs         []attrJSON `json:"attrs,omitempty"`
}

func (s *Server) apiEvents(w http.ResponseWriter, r *http.Request, _ *Ctx) {
	f, _, err := ParseEventQuery(r.URL.Query(), eventPageMax)
	if err != nil {
		apiBadQuery(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	pg, err := s.st.SearchEventsPage(ctx, f)
	if err != nil {
		plain(w, http.StatusServiceUnavailable, msgStore)
		return
	}
	list := pg.Events
	out := struct {
		API    string      `json:"api"`
		Events []eventJSON `json:"events"`
		// NextBefore continues the search (pass it as before): after a
		// full page, or after a partial one.
		NextBefore *int64 `json:"next_before"`
		// Partial: the search stopped early at the server's per-request
		// budget; older matches may exist below next_before.
		Partial bool `json:"partial"`
	}{API: apiVersion, Events: make([]eventJSON, 0, len(list))}
	for _, e := range list {
		x := eventJSON{ID: e.RowID, Source: e.Source, Kind: string(e.Kind), Outcome: outcomeText(e.Outcome), Action: actionText(e.Action),
			Received: e.Received.UTC(), Host: e.Host, App: e.App, Subject: e.Subject, RemoteAddr: addrText(e.RemoteAddr),
			RemotePort: e.RemotePort, LocalAddr: addrText(e.LocalAddr), LocalPort: e.LocalPort, Protocol: e.Protocol,
			Parser: e.Parser, ParserVersion: e.ParserVersion}
		if !e.Observed.IsZero() {
			t := e.Observed.UTC()
			x.Observed = &t
		}
		for _, a := range e.Attrs {
			x.Attrs = append(x.Attrs, attrJSON{Key: a.Key, Value: a.Value})
		}
		out.Events = append(out.Events, x)
	}
	switch {
	case len(list) > 0 && len(list) == f.Limit:
		id := list[len(list)-1].RowID
		out.NextBefore = &id
	case pg.Partial && pg.Next > 0:
		id := pg.Next
		out.NextBefore, out.Partial = &id, true
	}
	writeJSON(w, http.StatusOK, out)
}

type statusJSON struct {
	API     string      `json:"api"`
	Version string      `json:"version,omitempty"`
	Engine  engineJSON  `json:"engine"`
	Intake  intakeJSON  `json:"intake"`
	Storage storageJSON `json:"storage"`
	Runtime runtimeJSON `json:"runtime"`
	// Backup is the state of backups started from the settings page
	// (known false until one ran since start).
	Backup backupStatusJSON `json:"backup"`
	// Suite is suite pairing: on (the provider runs) and frozen (a pairing
	// records write could not be confirmed; every suite request is
	// refused until the records read back).
	Suite suiteStatusJSON `json:"suite"`
	// Open is the open incident count by severity. It is null when the
	// token lacks read:incidents (this route needs only read:coverage) or
	// the store did not answer.
	Open map[string]int `json:"open"`
}

type suiteStatusJSON struct {
	On     bool `json:"on"`
	Frozen bool `json:"frozen"`
}

// intakeJSON is the intake side of coverage: records dropped because the
// engine's queue was full, summed over every source's stored counters.
type intakeJSON struct {
	Known        bool   `json:"known"` // false: the store did not answer
	DroppedTotal uint64 `json:"dropped_total"`
}

type runtimeJSON struct {
	Goroutines int `json:"goroutines"`
	// The web listener's connection cap (AEGIS_MAX_CONNS): connections open
	// now, the cap, and connections closed on accept at the cap since start.
	HTTPConnsOpen    int64  `json:"http_conns_open"`
	HTTPConnsMax     int64  `json:"http_conns_max"`
	HTTPConnsRefused uint64 `json:"http_conns_refused"`
}

type engineJSON struct {
	Known           bool       `json:"known"` // false: no engine status is connected; nothing below is meaningful
	State           string     `json:"state"`
	Reason          string     `json:"reason,omitempty"`
	QueueDepth      int        `json:"queue_depth"`
	QueueCapacity   int        `json:"queue_capacity"`
	EventsPerSecond float64    `json:"events_per_second"`
	LastBatchAt     *time.Time `json:"last_batch_at"`
	LastBatchMicros int64      `json:"last_batch_micros"`
	EndToEndMicros  int64      `json:"end_to_end_micros"`
	EventsCommitted uint64     `json:"events_committed"`
	LostEvents      uint64     `json:"lost_events"` // only events still queued when the Stop deadline passed
	CommitErrors    uint64     `json:"commit_errors"`

	RejectedBatches     uint64 `json:"rejected_batches"`
	QuarantinedEvents   uint64 `json:"quarantined_events"`
	QuarantinedFindings uint64 `json:"quarantined_findings"`
	LostEvidenceRefs    uint64 `json:"lost_evidence_refs"`
	ClockRejected       uint64 `json:"clock_rejected"`
	StateSaveFailures   uint64 `json:"state_save_failures"`
	StateTooLarge       uint64 `json:"state_too_large"`
	CountersDiscarded   uint64 `json:"counters_discarded"`

	LastCommitError     string `json:"last_commit_error"` // fixed vocabulary; "" when none failed
	IntakeDropped       uint64 `json:"intake_dropped"`
	IntakeDroppedRecent uint64 `json:"intake_dropped_recent"`
	RefusedWhileFull    uint64 `json:"refused_while_full"`
	CountersWhileFull   uint64 `json:"counters_while_full"`
	Backpressure        bool   `json:"backpressure"`
	WarmupEvents        int    `json:"warmup_events"`
	WarmupMicros        int64  `json:"warmup_micros"`
	WarmupTruncated     bool   `json:"warmup_truncated"`
	RulePanics          uint64 `json:"rule_panics"`
	InvalidFindings     uint64 `json:"invalid_findings"`
	QueueBytes          int64  `json:"queue_bytes"`
	QueueBytesCapacity  int64  `json:"queue_bytes_capacity"`
	RefusedBytes        uint64 `json:"refused_bytes"`
	IntakeDeferred      uint64 `json:"intake_deferred"`
	ClockSteps          uint64 `json:"clock_steps"`
	ClockStepped        bool   `json:"clock_stepped"`
	StateSavesSkipped   uint64 `json:"state_saves_skipped"`
	ParserPanics        uint64 `json:"parser_panics"`
	UncertainCommits    uint64 `json:"uncertain_commits"`
	LostFindings        uint64 `json:"lost_findings"`
	// LostAtStopFull and LostFindingsAtStopFull: of lost_events and
	// lost_findings, those lost because storage was full at stop.
	LostAtStopFull         uint64 `json:"lost_at_stop_full"`
	LostFindingsAtStopFull uint64 `json:"lost_findings_at_stop_full"`
	RuleDropped            uint64 `json:"rule_dropped"`
	RuleEvicted            uint64 `json:"rule_evicted"`
	RuleClockRebased       uint64 `json:"rule_clock_rebased"`
	RuleCapacity           bool   `json:"rule_capacity"`
	RuleFailure            bool   `json:"rule_failure"`
	FindingsWhileFull      uint64 `json:"findings_while_full"`
	FindingsCoalesced      uint64 `json:"findings_coalesced"`
	HeldBatches            int    `json:"held_batches"`
	HeldBytes              int64  `json:"held_bytes"`
	RuleEvictedActive      uint64 `json:"rule_evicted_active"`

	Maintenance maintJSON `json:"maintenance"`
	// Rules is each rule's capacity view (at most 256), in engine order.
	Rules []ruleJSON `json:"rules"`
}

type ruleJSON struct {
	ID            string `json:"id"`
	Revision      uint16 `json:"revision"`
	Entries       int    `json:"entries"`
	Capacity      int    `json:"capacity"`
	Dropped       uint64 `json:"dropped"`
	Evicted       uint64 `json:"evicted"`
	EvictedActive uint64 `json:"evicted_active"`
	ClockRebased  uint64 `json:"clock_rebased"`
}

// maintJSON is the store's maintenance state: integrity check and
// size-based retention. Fixed words and counts only; "" means not reported.
type maintJSON struct {
	Integrity           string     `json:"integrity"` // verified, checking, failed, unverified, check_error
	IntegrityBackground bool       `json:"integrity_background"`
	SizeMode            string     `json:"size_mode"` // prune, refuse
	SizeHighPct         int        `json:"size_high_pct"`
	SizeLowPct          int        `json:"size_low_pct"`
	SizePolicyInvalid   bool       `json:"size_policy_invalid"`
	SpaceRuns           uint64     `json:"space_runs"`
	SpaceEventsDeleted  uint64     `json:"space_events_deleted"`
	SpaceLastRun        *time.Time `json:"space_last_run"`
	SpaceLastOutcome    string     `json:"space_last_outcome"`
	SpaceProtectedOnly  bool       `json:"space_protected_only"`
	// SpaceLastDeleted is the events the last size run deleted.
	SpaceLastDeleted int64 `json:"space_last_deleted"`
	// Sizes as last read (0 until a reading or a size check): the quota
	// measure (pages in use; what space_max_bytes bounds) and the database
	// and WAL files on disk. The store reads them again when a status is
	// built and the last reading is more than a few seconds old;
	// space_sizes_at is when they were read (null until then).
	SpaceUsedBytes int64      `json:"space_used_bytes"`
	SpaceMaxBytes  int64      `json:"space_max_bytes"`
	SpaceFileBytes int64      `json:"space_file_bytes"`
	SpaceWALBytes  int64      `json:"space_wal_bytes"`
	SpaceSizesAt   *time.Time `json:"space_sizes_at"`
	// Evidence kept by tier and the recent floor, as of the last run that
	// acted (0 / false until one did). space_floor_warn: the floor's events
	// did not fit space_floor_share_pct of the cap, so the floor in force
	// (space_floor_seconds) was shortened.
	SpaceProtectedOld    int64 `json:"space_protected_old"`
	SpaceProtectedRecent int64 `json:"space_protected_recent"`
	SpaceFloorWarn       bool  `json:"space_floor_warn"`
	SpaceFloorSeconds    int64 `json:"space_floor_seconds"`
	SpaceFloorBytes      int64 `json:"space_floor_bytes"`
	SpaceFloorEvents     int64 `json:"space_floor_events"`
	SpaceBytesPerEvent   int64 `json:"space_bytes_per_event"`
	SpaceFloorSharePct   int   `json:"space_floor_share_pct"`
	// The global evidence bound as of the last run that evaluated it (0 /
	// false until one did): incident evidence links across all incidents,
	// the links space_evidence_share_pct of the cap allows, whether the
	// links were over that budget, and the links it released since start
	// (space_evidence_released: the share only). budget_evidence_released
	// is the links the per-incident evidence budget released since start,
	// evidence_released the sum of both (every evidence link released
	// from protection since start).
	// space_recent_only: the last run found mostly events of the last few
	// minutes above the high mark (the cap is too small for the ingest
	// rate).
	SpaceEvidenceLinks     int64  `json:"space_evidence_links"`
	SpaceEvidenceBudget    int64  `json:"space_evidence_budget"`
	SpaceEvidenceSharePct  int    `json:"space_evidence_share_pct"`
	SpaceEvidenceBound     bool   `json:"space_evidence_bound"`
	SpaceEvidenceReleased  uint64 `json:"space_evidence_released"`
	BudgetEvidenceReleased uint64 `json:"budget_evidence_released"`
	EvidenceReleased       uint64 `json:"evidence_released"`
	SpaceRecentOnly        bool   `json:"space_recent_only"`
	// The last size run: evidence links it released, the deepest phase of
	// the global evidence bound it reached (0 none, 1 middle, 2 ends,
	// 3 whole incidents), whether a refused batch forced it, the bytes its
	// own deletes freed, and whether a forced run found no room.
	SpaceLastReleased      int64 `json:"space_last_released"`
	SpaceLastEvidencePhase int   `json:"space_last_evidence_phase"`
	SpaceLastForced        bool  `json:"space_last_forced"`
	SpaceLastFreedBytes    int64 `json:"space_last_freed_bytes"`
	SpaceForcedNoRoom      bool  `json:"space_forced_no_room"`
	// SpaceLastEarly: the last size run started below the high watermark
	// because the measured growth would have reached it before the next
	// run.
	SpaceLastEarly bool `json:"space_last_early"`
}

// countOpenIf counts open incidents only when allowed; nil, nil otherwise.
func (s *Server) countOpenIf(ctx context.Context, allowed bool) (map[detect.Severity]int, error) {
	if !allowed {
		return nil, nil
	}
	return s.st.CountOpen(ctx)
}

func maintJSONOf(m store.MaintStatus) maintJSON {
	out := maintJSON{Integrity: vocab(string(m.Integrity)), IntegrityBackground: m.IntegrityBackground,
		SizeMode: vocab(string(m.SizeMode)), SizeHighPct: m.SizeHighPct, SizeLowPct: m.SizeLowPct,
		SizePolicyInvalid: m.SizePolicyInvalid, SpaceRuns: m.SpaceRuns, SpaceEventsDeleted: m.SpaceEventsDeleted,
		SpaceLastOutcome: vocab(string(m.SpaceLastOutcome)), SpaceProtectedOnly: m.SpaceProtectedOnly,
		SpaceLastDeleted: max(m.SpaceLastDeleted, 0), SpaceUsedBytes: max(m.SpaceUsedBytes, 0), SpaceMaxBytes: max(m.SpaceMaxBytes, 0),
		SpaceFileBytes: max(m.SpaceFileBytes, 0), SpaceWALBytes: max(m.SpaceWALBytes, 0),
		SpaceProtectedOld: max(m.SpaceProtectedOld, 0), SpaceProtectedRecent: max(m.SpaceProtectedRecent, 0),
		SpaceFloorWarn: m.SpaceFloorWarn, SpaceFloorSeconds: int64(max(m.SpaceFloor, 0) / time.Second),
		SpaceFloorBytes: max(m.SpaceFloorBytes, 0), SpaceFloorEvents: max(m.SpaceFloorEvents, 0),
		SpaceBytesPerEvent: max(m.SpaceBytesPerEvent, 0), SpaceFloorSharePct: max(m.SpaceFloorSharePct, 0),
		SpaceEvidenceLinks: max(m.SpaceEvidenceLinks, 0), SpaceEvidenceBudget: max(m.SpaceEvidenceBudget, 0),
		SpaceEvidenceSharePct: max(m.SpaceEvidenceSharePct, 0), SpaceEvidenceBound: m.SpaceEvidenceBound,
		SpaceEvidenceReleased: m.SpaceEvidenceReleased, BudgetEvidenceReleased: m.BudgetEvidenceReleased,
		EvidenceReleased: m.EvidenceReleased(), SpaceRecentOnly: m.SpaceRecentOnly,
		SpaceLastReleased: max(m.SpaceLastReleased, 0), SpaceLastEvidencePhase: max(m.SpaceLastEvidencePhase, 0),
		SpaceLastForced: m.SpaceLastForced, SpaceLastFreedBytes: max(m.SpaceLastFreedBytes, 0), SpaceForcedNoRoom: m.SpaceForcedNoRoom,
		SpaceLastEarly: m.SpaceLastEarly}
	if !m.SpaceLastRun.IsZero() {
		t := m.SpaceLastRun.UTC()
		out.SpaceLastRun = &t
	}
	if !m.SpaceSizesAt.IsZero() {
		t := m.SpaceSizesAt.UTC()
		out.SpaceSizesAt = &t
	}
	return out
}

type storageJSON struct {
	Known    bool  `json:"known"`
	Bytes    int64 `json:"bytes"`
	MaxBytes int64 `json:"max_bytes"` // 0 = no cap
}

func (s *Server) runtimeJSON() runtimeJSON {
	cs := s.ConnStats()
	return runtimeJSON{Goroutines: runtime.NumGoroutine(), HTTPConnsOpen: cs.Open, HTTPConnsMax: cs.Max, HTTPConnsRefused: cs.Refused}
}

// apiStatus is the service's health for automation (scope read:coverage):
// engine state and storage use, never configuration or secrets. Open
// incident counts are included only for a token that also holds
// read:incidents; otherwise "open" is null.
func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request, c *Ctx) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out := statusJSON{API: apiVersion, Version: s.about.Version, Engine: engineJSON{State: "unknown"},
		Runtime: s.runtimeJSON(), Backup: s.backupStatus(),
		Suite: suiteStatusJSON{On: s.pairing.Service != nil, Frozen: s.pairing.Service.RecordsFrozen()}}
	if s.status != nil {
		st := s.status.EngineStatus()
		out.Engine = engineJSON{Known: true, State: vocab(st.State), Reason: vocab(st.Reason), QueueDepth: st.QueueDepth,
			QueueCapacity: st.QueueCapacity, EventsCommitted: st.EventsCommitted, LostEvents: st.LostEvents,
			CommitErrors: st.CommitErrors, LastBatchMicros: st.LastBatchLatency.Microseconds(),
			EndToEndMicros:  st.EndToEndLatency.Microseconds(),
			RejectedBatches: st.RejectedBatches, QuarantinedEvents: st.QuarantinedEvents, QuarantinedFindings: st.QuarantinedFindings,
			LostEvidenceRefs: st.LostEvidenceRefs, ClockRejected: st.ClockRejected, StateSaveFailures: st.StateSaveFailures,
			StateTooLarge: st.StateTooLarge, CountersDiscarded: st.CountersDiscarded,
			LastCommitError: vocab(st.LastCommitError), IntakeDropped: st.IntakeDropped, IntakeDroppedRecent: st.IntakeDroppedRecent,
			RefusedWhileFull: st.RefusedWhileFull, CountersWhileFull: st.CountersWhileFull, Backpressure: st.Backpressure,
			WarmupEvents: max(st.WarmupEvents, 0), WarmupMicros: st.WarmupDuration.Microseconds(), WarmupTruncated: st.WarmupTruncated,
			RulePanics: st.RulePanics, InvalidFindings: st.InvalidFindings, Maintenance: maintJSONOf(st.Storage),
			QueueBytes: st.QueueBytes, QueueBytesCapacity: st.QueueBytesCapacity, RefusedBytes: st.RefusedBytes,
			IntakeDeferred: st.IntakeDeferred, ClockSteps: st.ClockSteps, ClockStepped: st.ClockStepped,
			StateSavesSkipped: st.StateSavesSkipped, ParserPanics: st.ParserPanics, UncertainCommits: st.UncertainCommits,
			LostFindings: st.LostFindings, RuleDropped: st.RuleDropped, RuleEvicted: st.RuleEvicted,
			LostAtStopFull: st.LostAtStopFull, LostFindingsAtStopFull: st.LostFindingsAtStopFull,
			RuleClockRebased: st.RuleClockRebased, RuleCapacity: st.RuleCapacity,
			RuleFailure: st.RuleFailure, FindingsWhileFull: st.FindingsWhileFull,
			FindingsCoalesced: st.FindingsCoalesced, HeldBatches: max(st.HeldBatches, 0), HeldBytes: max(st.HeldBytes, 0),
			RuleEvictedActive: st.RuleEvictedActive, Rules: []ruleJSON{}}
		for _, r := range ruleRows(st.Rules) {
			out.Engine.Rules = append(out.Engine.Rules, ruleJSON{ID: r.ID, Revision: r.Revision, Entries: r.Entries,
				Capacity: r.Capacity, Dropped: r.Dropped, Evicted: r.Evicted, EvictedActive: r.EvictedActive, ClockRebased: r.ClockRebased})
		}
		if st.EventsPerSecond == st.EventsPerSecond && st.EventsPerSecond >= 0 && st.EventsPerSecond < 1e12 {
			out.Engine.EventsPerSecond = st.EventsPerSecond
		}
		if !st.LastBatchAt.IsZero() {
			t := st.LastBatchAt.UTC()
			out.Engine.LastBatchAt = &t
		}
		if out.Engine.State == "" {
			out.Engine.State = "unknown"
		}
	}
	if stats, err := s.st.SourceStats(ctx); err == nil {
		out.Intake = intakeJSON{Known: true, DroppedTotal: droppedTotal(stats)}
	}
	// read:coverage alone does not reveal incident counts.
	mayCount := c != nil && c.Token != nil && slices.Contains(c.Token.Scopes, store.ScopeReadIncidents)
	if counts, err := s.countOpenIf(ctx, mayCount); err == nil && mayCount {
		out.Open = map[string]int{}
		for sev := detect.SevInfo; sev <= detect.SevCritical; sev++ {
			out.Open[sev.String()] = counts[sev]
		}
	}
	if size, err := s.st.SizeBytes(ctx); err == nil {
		if ret, err := s.st.Retention(ctx); err == nil {
			out.Storage = storageJSON{Known: true, Bytes: size, MaxBytes: ret.MaxBytes}
		}
	}
	writeJSON(w, http.StatusOK, out)
}
