// Package ingest composes offline event processing and visibility accounting.
// It has no listeners, collectors, credentials, persistence or output delivery.
package ingest

import (
	"errors"
	"github.com/UnixDaemon12/security-goblin/internal/health"
	"github.com/UnixDaemon12/security-goblin/internal/pipeline"
	"time"
)

var ErrAccounting = errors.New("offline accounting invariant failed")

// Coordinator requires one serialized owner. All mutable components are private.
// Accepted means processed in memory, never stored durably or delivered.
type Coordinator struct {
	tracker  *health.Tracker
	detector *pipeline.Detector
	clockGap bool
	failed   bool
}

func New() *Coordinator { return &Coordinator{tracker: health.New(), detector: pipeline.New()} }
func (c *Coordinator) Register(id string) error {
	if c.failed {
		return ErrAccounting
	}
	return c.tracker.Register(id)
}
func (c *Coordinator) mark(err error) error {
	if errors.Is(err, health.ErrClock) || errors.Is(err, pipeline.ErrClock) {
		c.clockGap = true
	}
	return err
}
func (c *Coordinator) Heartbeat(id string, now time.Time) error {
	if c.failed {
		return ErrAccounting
	}
	return c.mark(c.tracker.Heartbeat(id, now))
}
func (c *Coordinator) Snapshot(now time.Time) ([]health.View, error) {
	if c.failed {
		return nil, ErrAccounting
	}
	v, err := c.tracker.Snapshot(now)
	if err != nil {
		return nil, c.mark(err)
	}
	if c.clockGap {
		for i := range v {
			v[i].KnownGap = true
		}
	}
	return v, nil
}

// Process never refreshes heartbeat. Unknown sources fail before parsing, and
// clock refusal precedes mutation. Callers must bound framing before this API.
func (c *Coordinator) Process(source string, raw []byte, now time.Time) (pipeline.Result, error) {
	if c.failed {
		return pipeline.Result{}, ErrAccounting
	}
	if err := c.tracker.Validate(source, now); err != nil {
		return pipeline.Result{}, c.mark(err)
	}
	event, err := pipeline.Decode(raw)
	result := pipeline.Result{Disposition: pipeline.Rejected}
	outcome := health.Rejected
	if err == nil {
		result, err = c.detector.ObserveResult(source, event, now)
		switch result.Disposition {
		case pipeline.Accepted:
			outcome = health.Accepted
		case pipeline.Duplicate:
			outcome = health.Duplicate
		case pipeline.Rejected:
			outcome = health.Rejected
		case pipeline.Dropped:
			outcome = health.Dropped
		default:
			c.failed = true
			return pipeline.Result{}, ErrAccounting
		}
	}
	// With private state and serialized ownership, registration/time remain valid
	// from preflight. An unexpected accounting error permanently fails closed.
	if recordErr := c.tracker.Record(source, outcome, now); recordErr != nil {
		c.failed = true
		return pipeline.Result{}, ErrAccounting
	}
	return result, err
}
