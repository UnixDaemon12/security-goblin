package rules

import (
	"math"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// source.silent parameters.
const (
	SourceSilentID       = "source.silent"
	SourceSilentCapacity = 4096 // tracked sources
	// SourceSilentRevision 2: a far-future clock is rebased on Tick and
	// receipt times stamped after it are clamped.
	SourceSilentRevision = 2
)

type silentState struct {
	lastSeen time.Time // latest event observed by this rule
	silent   bool      // a finding was emitted for the current episode
}

// SourceSilent fires on Tick for each enabled source with ExpectedEvery > 0
// whose latest receipt (from the source view or from events this rule has
// observed) is older than 2*ExpectedEvery, or that has received nothing for
// 2*ExpectedEvery since the rule's first Tick. It fires once per silence
// episode; the episode ends when data arrives again. Its findings carry no
// evidence (nothing was received); the store accepts them and identifies
// them by rule, group key (the source id) and At, so a retransmit is a
// no-op and a later episode is a new finding.
//
// Not guaranteed: a source that keeps sending noise while its security logs
// stopped is not silent to this rule. Detection resolution is the Tick
// interval. After a restart, sources with an open source.silent incident must
// be restored with RestoreOpen, or the episode fires again.
type SourceSilent struct {
	clk     clock
	start   time.Time
	views   []detect.SourceView
	watch   map[string]struct{} // enabled sources with an expectation
	m       map[string]*silentState
	dropped uint64
}

func NewSourceSilent() *SourceSilent { return &SourceSilent{m: make(map[string]*silentState)} }

func (r *SourceSilent) ID() string       { return SourceSilentID }
func (r *SourceSilent) Revision() uint16 { return SourceSilentRevision }
func (r *SourceSilent) Describe() string {
	return "A source stopped sending for more than twice its expected interval."
}

// SetSources replaces the source view. Views beyond SourceSilentCapacity are
// ignored and counted in Dropped.
func (r *SourceSilent) SetSources(vs []detect.SourceView) {
	n := min(len(vs), SourceSilentCapacity)
	r.dropped += uint64(len(vs) - n)
	r.views = append(r.views[:0], vs[:n]...)
	r.watch = make(map[string]struct{}, n)
	for _, v := range r.views {
		if v.Enabled && v.ExpectedEvery > 0 {
			r.watch[v.ID] = struct{}{}
		}
	}
}

// RestoreOpen marks sources whose source.silent incident is still open, so a
// restart does not report the same episode again. Group keys are source ids.
func (r *SourceSilent) RestoreOpen(groupKeys []string) {
	for _, id := range groupKeys {
		if st := r.state(id); st != nil {
			st.silent = true
		}
	}
}

func (r *SourceSilent) state(id string) *silentState {
	st := r.m[id]
	if st == nil {
		if len(r.m) >= SourceSilentCapacity {
			return nil
		}
		st = &silentState{}
		r.m[id] = st
	}
	return st
}

func (r *SourceSilent) Observe(e *event.Event) []detect.Finding {
	now := r.clk.at(e.Received)
	st := r.m[e.Source]
	if st == nil {
		// Only watched sources are tracked; this keeps the map bounded by
		// configuration, not by event content.
		if _, ok := r.watch[e.Source]; !ok {
			return nil
		}
		if st = r.state(e.Source); st == nil {
			r.dropped++
			return nil
		}
	}
	st.lastSeen = now
	st.silent = false
	return nil
}

func (r *SourceSilent) Tick(t time.Time) []detect.Finding {
	now, rebased := r.clk.tick(t)
	if rebased {
		if r.start.After(now) {
			r.start = now
		}
		for _, st := range r.m {
			if st.lastSeen.After(now) {
				st.lastSeen = now
			}
		}
	}
	if r.start.IsZero() {
		r.start = now
	}
	var out []detect.Finding
	live := make(map[string]struct{}, len(r.views))
	for _, v := range r.views {
		if !v.Enabled || v.ExpectedEvery <= 0 {
			continue
		}
		live[v.ID] = struct{}{}
		st := r.state(v.ID)
		if st == nil {
			r.dropped++
			continue
		}
		ref := v.LastReceived
		if st.lastSeen.After(ref) {
			ref = st.lastSeen
		}
		synthetic := ref.IsZero() // nothing ever received: measure from start
		if synthetic {
			ref = r.start
		}
		limit := time.Duration(math.MaxInt64)
		if v.ExpectedEvery <= math.MaxInt64/2 {
			limit = 2 * v.ExpectedEvery
		}
		if now.Sub(ref) <= limit {
			if !synthetic {
				st.silent = false // data is flowing: the episode is over
			}
			continue
		}
		if st.silent {
			continue
		}
		st.silent = true
		out = append(out, detect.Finding{
			RuleID: SourceSilentID, Revision: SourceSilentRevision, Severity: detect.SevMedium, Confidence: detect.ConfHigh,
			GroupKey: v.ID, Title: "Source stopped sending", At: now, Source: v.ID,
		})
	}
	for id := range r.m {
		if _, ok := live[id]; !ok {
			delete(r.m, id)
		}
	}
	return out
}

func (r *SourceSilent) Stats() detect.RuleStats {
	return detect.RuleStats{Entries: len(r.m), Capacity: SourceSilentCapacity, Dropped: r.dropped, ClockRebased: r.clk.rebased}
}
