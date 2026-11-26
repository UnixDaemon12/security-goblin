// Package capsule renders bounded synthetic incident explanations offline.
// It does not collect, persist, authenticate or verify evidence.
package capsule

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

const MaxAssets = 32
const MaxBytes = 16384

var ErrInput = errors.New("invalid capsule input")

// Atlas is optional asserted fixture context, not a verified topology response.
// Revision is a fixture-local sequence, not an Atlas API revision contract.
type Atlas struct {
	Revision uint64
	Observed time.Time
}
type Availability uint8

const (
	Unknown Availability = iota
	Available
	Unavailable
)

type Orbit struct {
	Observed time.Time
	State    Availability
}

// Input intentionally has no free-text fields. Handles are caller-local opaque
// numbers, never serialized. Assets are potentially affected, not compromised.
// MaxAge is explicit caller policy, bounded to one day. This is a fixture seam,
// not a decoder accepting untrusted JSON or an app export endpoint.
type Input struct {
	Observed, Received, Exported time.Time
	MaxAge                       time.Duration
	DetectionComplete            bool
	Assets                       []uint64
	Atlas                        *Atlas
	Orbit                        *Orbit
}
type context struct {
	Revision     uint64    `json:"revision,omitempty"`
	Observed     time.Time `json:"observed"`
	Freshness    string    `json:"freshness"`
	Availability string    `json:"availability,omitempty"`
}
type artifact struct {
	Version           int       `json:"version"`
	Mode              string    `json:"mode"`
	What              string    `json:"what_happened"`
	Observed          time.Time `json:"observed"`
	Received          time.Time `json:"received"`
	Exported          time.Time `json:"exported"`
	DetectionComplete bool      `json:"detection_complete"`
	Assets            []string  `json:"potentially_affected_asset_aliases"`
	Gaps              []string  `json:"coverage_gaps"`
	Atlas             *context  `json:"atlas,omitempty"`
	Orbit             *context  `json:"orbit,omitempty"`
	Caveat            string    `json:"caveat"`
}

func validTime(t time.Time) bool { return !t.IsZero() && t.Year() >= 2000 && t.Year() <= 9999 }

// Render returns a detached JSON artifact or nil on invalid input, never a
// truncated success. No filesystem/network access; no runtime storage wiring.
// Caller must serialize access to Input while this function reads it.
func Render(in Input) ([]byte, error) {
	if !validTime(in.Observed) || !validTime(in.Received) || !validTime(in.Exported) ||
		in.Observed.After(in.Received) || in.Received.After(in.Exported) ||
		in.MaxAge <= 0 || in.MaxAge > 24*time.Hour || len(in.Assets) > MaxAssets {
		return nil, ErrInput
	}
	a := artifact{Version: 1, Mode: "synthetic_offline", What: "auth.failure_burst", Observed: in.Observed.UTC(), Received: in.Received.UTC(), Exported: in.Exported.UTC(), DetectionComplete: in.DetectionComplete,
		Assets: make([]string, 0, len(in.Assets)), Gaps: make([]string, 0, 6), Caveat: "Asserted fixture context only; aliases are not anonymity, impact is not confirmed compromise, and no evidence integrity or durability is claimed."}
	seen := make(map[uint64]bool, len(in.Assets))
	for _, id := range in.Assets {
		if id == 0 || seen[id] {
			return nil, ErrInput
		}
		seen[id] = true
		a.Assets = append(a.Assets, "asset-"+strconv.Itoa(len(a.Assets)+1))
	}
	if !in.DetectionComplete {
		a.Gaps = append(a.Gaps, "detection_incomplete")
	}
	if len(in.Assets) == 0 {
		a.Gaps = append(a.Gaps, "affected_assets_unknown")
	}
	freshness := func(t time.Time) string {
		if in.Exported.Sub(t) > in.MaxAge {
			return "stale"
		}
		return "fresh"
	}
	if in.Atlas == nil {
		a.Gaps = append(a.Gaps, "atlas_unavailable")
	} else {
		if in.Atlas.Revision == 0 || !validTime(in.Atlas.Observed) || in.Atlas.Observed.After(in.Exported) {
			return nil, ErrInput
		}
		a.Atlas = &context{Revision: in.Atlas.Revision, Observed: in.Atlas.Observed.UTC(), Freshness: freshness(in.Atlas.Observed)}
		if a.Atlas.Freshness == "stale" {
			a.Gaps = append(a.Gaps, "atlas_stale")
		}
	}
	if in.Orbit == nil {
		a.Gaps = append(a.Gaps, "orbit_unavailable")
	} else {
		if !validTime(in.Orbit.Observed) || in.Orbit.Observed.After(in.Exported) || in.Orbit.State > Unavailable {
			return nil, ErrInput
		}
		states := [...]string{"unknown", "available", "unavailable"}
		a.Orbit = &context{Observed: in.Orbit.Observed.UTC(), Freshness: freshness(in.Orbit.Observed), Availability: states[in.Orbit.State]}
		if a.Orbit.Freshness == "stale" {
			a.Gaps = append(a.Gaps, "orbit_stale")
		}
		if in.Orbit.State == Unknown {
			a.Gaps = append(a.Gaps, "availability_unknown")
		}
	}
	out, err := json.Marshal(a)
	if err != nil || len(out) > MaxBytes {
		return nil, ErrInput
	}
	return out, nil
}
