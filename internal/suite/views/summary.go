// Package views holds the suite views Security Goblin serves to paired
// siblings (docs/pairing.md 6.4, the views proposal agreed with the Map
// Goblin project).
//
// security-summary v1 is built by construction from a struct holding only
// the allowed fields: nothing else exists in this package to serialise, so
// subjects, addresses, hostnames, raw log text, rule group keys, notes,
// evidence and incident titles can never reach a sibling through it.
// The proposal is not yet part of homelab/1 (no set defines Security
// Goblin views); the body may change when the Map Goblin session ratifies
// it.
package views

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
	"github.com/UnixDaemon12/security-goblin/internal/suite/provider"
)

// The security-summary bundle.
const (
	SummaryBundle  = "security-summary"
	SummaryVersion = 1
	SummaryPath    = "/api/suite/v1/security-summary"
	// MaxSummaryBody is the proposal's size bound.
	MaxSummaryBody = 1 << 10
	// ReasonUnavailable answers when the source cannot say: never a guess
	// and never an empty summary (unknown must not read as "no
	// incidents").
	ReasonUnavailable = "unavailable"
	// ReasonBadQuery is homelab/1's handler code for a query or body this
	// view does not take (set 1 handler-codes).
	ReasonBadQuery = "bad-query"
	// summaryTimeout bounds one call to the source.
	summaryTimeout = 3 * time.Second
	// summaryFresh: a snapshot younger than this is served as is.
	summaryFresh = 5 * time.Second
	// summaryStale: an older snapshot is still served (it carries its own
	// as_of) while a refresh runs, up to this age; beyond it the view
	// answers unavailable rather than old news.
	summaryStale = 60 * time.Second
	// summaryWait bounds how long Serve, which runs under the provider's
	// global lock, waits for a refresh when it has nothing to serve.
	summaryWait = 250 * time.Millisecond
	// maxCount caps every count at the kit's number bound (2^53 - 1), so a
	// JavaScript reader reads it exactly.
	maxCount = kit.MaxNumber
)

// Coverage is the coverage state.
type Coverage string

// Coverage states.
const (
	CoverageComplete Coverage = "complete"
	CoveragePartial  Coverage = "partial"
	CoverageUnknown  Coverage = "unknown"
)

// SourceCounts are the configured sources by health state.
type SourceCounts struct {
	Fresh     uint64 `json:"fresh"`
	Stale     uint64 `json:"stale"`
	Silent    uint64 `json:"silent"`
	NeverSeen uint64 `json:"never_seen"`
}

// SeverityCounts are open incidents by severity.
type SeverityCounts struct {
	Critical uint64 `json:"critical"`
	High     uint64 `json:"high"`
	Medium   uint64 `json:"medium"`
	Low      uint64 `json:"low"`
	Info     uint64 `json:"info"`
}

// EngineState is the detection engine's health as the wiring reports it,
// in the engine's own vocabulary (internal/engine.State). It is an input
// only: it never goes on the wire, it only lowers the coverage.
type EngineState string

// Engine states the summary distinguishes. Any other value, the empty
// one included (a wiring that does not report the engine), counts as not
// known to be running.
const (
	// EngineOK is the only state that leaves the coverage as computed.
	EngineOK EngineState = "ok"
	// EngineDegraded (storage errors or uncertain commits, retrying) and
	// EngineFull (storage quota reached, intake refused) are running but
	// may be missing events: coverage is at most partial.
	EngineDegraded EngineState = "degraded"
	EngineFull     EngineState = "full"
)

// SummaryInput is what the wiring computes over the store and the engine.
// It has exactly the proposal's fields plus Engine, which is not sent;
// NewestOpenAt is zero when nothing is open.
type SummaryInput struct {
	AsOf         time.Time
	Coverage     Coverage
	Sources      SourceCounts
	Open         SeverityCounts
	Acknowledged uint64
	NewestOpenAt time.Time
	// Engine is the engine's state. Only EngineOK keeps the coverage as
	// computed; degraded or full lowers complete to partial; anything
	// else (starting, stopped, unreported, unknown) makes it unknown.
	// Zero open counts with any coverage but complete mean "none known",
	// never "no incidents".
	Engine EngineState
}

// SummarySource gives the current summary. It must not block for long; it
// is given a context with a 3 s deadline.
type SummarySource interface {
	SecuritySummary(ctx context.Context) (SummaryInput, error)
}

// SummaryFunc adapts a function to SummarySource.
type SummaryFunc func(ctx context.Context) (SummaryInput, error)

// SecuritySummary calls f.
func (f SummaryFunc) SecuritySummary(ctx context.Context) (SummaryInput, error) { return f(ctx) }

// summaryBody is the wire body: the only type this view serialises.
type summaryBody struct {
	AsOf         string         `json:"as_of"`
	Coverage     Coverage       `json:"coverage"`
	Sources      SourceCounts   `json:"sources"`
	Open         SeverityCounts `json:"open"`
	Acknowledged uint64         `json:"acknowledged"`
	NewestOpenAt *string        `json:"newest_open_at"`
}

// SummaryKeys are the body's top-level keys, exactly.
var SummaryKeys = []string{"acknowledged", "as_of", "coverage", "newest_open_at", "open", "sources"}

func capped(n uint64) uint64 { return min(n, maxCount) }

// Body builds the wire body from in. Coverage is never upgraded: a value
// outside the three states is unknown; "complete" with any stale, silent
// or never-seen source, or with no source at all, is reported as partial
// or unknown; no source at all is unknown; an engine that is not ok
// lowers it as SummaryInput.Engine says.
func Body(in SummaryInput) ([]byte, error) {
	s := in.Sources
	s = SourceCounts{capped(s.Fresh), capped(s.Stale), capped(s.Silent), capped(s.NeverSeen)}
	cov := in.Coverage
	switch {
	case cov != CoverageComplete && cov != CoveragePartial && cov != CoverageUnknown:
		cov = CoverageUnknown
	case s.Fresh+s.Stale+s.Silent+s.NeverSeen == 0:
		cov = CoverageUnknown
	case cov == CoverageComplete && (s.Stale+s.Silent+s.NeverSeen > 0 || s.Fresh == 0):
		cov = CoveragePartial
	}
	switch in.Engine {
	case EngineOK:
	case EngineDegraded, EngineFull:
		if cov == CoverageComplete {
			cov = CoveragePartial
		}
	default:
		cov = CoverageUnknown
	}
	o := in.Open
	b := summaryBody{
		AsOf:         in.AsOf.UTC().Truncate(time.Second).Format(time.RFC3339),
		Coverage:     cov,
		Sources:      s,
		Open:         SeverityCounts{capped(o.Critical), capped(o.High), capped(o.Medium), capped(o.Low), capped(o.Info)},
		Acknowledged: capped(in.Acknowledged),
	}
	if !in.NewestOpenAt.IsZero() {
		t := in.NewestOpenAt.UTC().Truncate(time.Second).Format(time.RFC3339)
		b.NewestOpenAt = &t
	}
	if in.AsOf.IsZero() || in.AsOf.Year() < 2000 || in.AsOf.Year() > 9999 ||
		(!in.NewestOpenAt.IsZero() && (in.NewestOpenAt.Year() < 2000 || in.NewestOpenAt.Year() > 9999)) {
		return nil, errBadTime
	}
	return json.Marshal(b)
}

type viewError string

func (e viewError) Error() string { return string(e) }

const errBadTime = viewError("a summary time is out of range")

// SummaryView is the provider route for security-summary v1. A source
// error, a panic in the source or a body out of shape answers a signed 503
// "unavailable" with no body.
//
// The provider runs Serve under its one global lock, so Serve never calls
// the source itself (RC-SUITE-2): it serves a cached snapshot and starts
// at most one refresh at a time, in its own goroutine, outside the lock.
// A snapshot younger than 5 s is served as is; an older one up to 60 s is
// served (its as_of says how old it is) while a refresh runs; with nothing
// to serve, Serve waits at most 250 ms for the refresh, then answers
// unavailable. The refresh calls the source with a 3 s deadline.
func SummaryView(src SummarySource) provider.View {
	c := &summaryCache{src: src, now: time.Now}
	return provider.View{
		Path:   SummaryPath,
		Method: http.MethodGet,
		Bundle: SummaryBundle,
		Serve: func(r provider.ViewRequest) provider.ViewAnswer {
			if src == nil || r.Query != "" || len(r.Body) != 0 || r.Grant.Version != SummaryVersion {
				if src != nil && (r.Query != "" || len(r.Body) != 0) {
					return provider.ViewAnswer{Status: http.StatusBadRequest, Reason: ReasonBadQuery}
				}
				return unavailableAnswer
			}
			return c.serve()
		},
	}
}

var unavailableAnswer = provider.ViewAnswer{Status: http.StatusServiceUnavailable, Reason: ReasonUnavailable}

// summaryCache is SummaryView's snapshot and its single refresh.
type summaryCache struct {
	src SummarySource
	now func() time.Time

	mu      sync.Mutex
	body    []byte        // the last good body; nil before the first
	at      time.Time     // when body was computed
	running chan struct{} // closed when the refresh in flight ends; nil when none
}

// serve answers from the snapshot, starting a refresh when it is not
// fresh. It blocks for at most summaryWait.
func (c *summaryCache) serve() provider.ViewAnswer {
	c.mu.Lock()
	age := c.now().Sub(c.at)
	if c.body != nil && age >= 0 && age < summaryFresh {
		body := c.body
		c.mu.Unlock()
		return provider.ViewAnswer{Status: http.StatusOK, Body: body}
	}
	done := c.startLocked()
	if c.body != nil && age >= 0 && age < summaryStale {
		body := c.body
		c.mu.Unlock()
		return provider.ViewAnswer{Status: http.StatusOK, Body: body}
	}
	c.mu.Unlock()
	t := time.NewTimer(summaryWait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		return unavailableAnswer
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if age := c.now().Sub(c.at); c.body != nil && age >= 0 && age < summaryStale {
		return provider.ViewAnswer{Status: http.StatusOK, Body: c.body}
	}
	return unavailableAnswer
}

// startLocked starts a refresh unless one is running, and returns the
// channel closed when the running refresh ends. c.mu is held.
func (c *summaryCache) startLocked() <-chan struct{} {
	if c.running != nil {
		return c.running
	}
	done := make(chan struct{})
	c.running = done
	go c.refresh(done)
	return done
}

// refresh computes one body outside every lock. A failure keeps the last
// good body (it ages out after summaryStale).
func (c *summaryCache) refresh(done chan struct{}) {
	body, ok := c.compute()
	c.mu.Lock()
	if ok {
		c.body, c.at = body, c.now()
	}
	c.running = nil
	c.mu.Unlock()
	close(done)
}

// compute calls the source once; a panic in it is a failure.
func (c *summaryCache) compute() (body []byte, ok bool) {
	defer func() {
		if recover() != nil {
			body, ok = nil, false
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), summaryTimeout)
	defer cancel()
	in, err := c.src.SecuritySummary(ctx)
	if err != nil {
		return nil, false
	}
	body, err = Body(in)
	if err != nil || len(body) > MaxSummaryBody {
		return nil, false
	}
	return body, true
}

// Offered is the bundle list for provider.Config.Offered.
func Offered() []kit.BundleVersion {
	return []kit.BundleVersion{{Name: SummaryBundle, Version: SummaryVersion}}
}
