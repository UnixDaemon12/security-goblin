package web

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Shared view helpers for the product pages. Everything that came from a
// log line, a source or a user is untrusted: html/template escapes HTML, and
// vis makes control and bidirectional characters visible so a hostile line
// cannot reorder or hide what an admin reads.

func itoa(n int) string { return strconv.Itoa(n) }

func fmtRate(v float64) string {
	if v != v || v < 0 { // NaN or negative: not a rate
		return "unknown"
	}
	return strconv.FormatFloat(v, 'f', 1, 64) + "/s"
}

// fmtAge is a short "how long ago" for a past time.
func fmtAge(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	switch {
	case d < 0:
		return "in the future (clock skew)"
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return itoa(int(d/time.Minute)) + " min ago"
	case d < 48*time.Hour:
		return itoa(int(d/time.Hour)) + " h ago"
	}
	return itoa(int(d/(24*time.Hour))) + " days ago"
}

// fmtEvery is an expected-interval for display.
func fmtEvery(d time.Duration) string {
	switch {
	case d <= 0:
		return "not set"
	case d%(24*time.Hour) == 0:
		return itoa(int(d/(24*time.Hour))) + " d"
	case d%time.Hour == 0:
		return itoa(int(d/time.Hour)) + " h"
	}
	return itoa(int(d/time.Minute)) + " min"
}

// isHidden reports a rune that changes or hides how text reads: C0/C1
// controls, DEL, line/paragraph separators, bidi embeddings, overrides and
// isolates, zero-width and BOM characters.
func isHidden(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 ||
		(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || (r >= 0x200b && r <= 0x200f) ||
		r == 0xfeff || r == 0x061c || r == utf8.RuneError
}

// vis returns s with hidden runes shown as \u{XXXX} (and invalid UTF-8 as
// \xNN), keeping newlines and tabs when keepLines is set.
func visText(s string, keepLines bool) string {
	clean := true
	for _, r := range s {
		if isHidden(r) && !(keepLines && (r == '\n' || r == '\t')) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			b.WriteString(`\x`)
			b.WriteString(hex2(s[i]))
		case keepLines && (r == '\n' || r == '\t'):
			b.WriteRune(r)
		case isHidden(r):
			b.WriteString(`\u{`)
			b.WriteString(strings.ToUpper(strconv.FormatInt(int64(r), 16)))
			b.WriteString(`}`)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

func hex2(c byte) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{digits[c>>4], digits[c&15]})
}

// vis is the template function for one-line untrusted text.
func vis(s string) string { return visText(s, false) }

// visLines keeps line breaks (notes).
func visLines(s string) string { return visText(s, true) }

// rawVis shows a raw log line: every hidden rune and invalid byte visible.
func rawVis(b []byte) string { return visText(string(b), false) }

func addrText(a interface {
	IsValid() bool
	String() string
}) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func outcomeText(o event.Outcome) string {
	switch o {
	case event.OutcomeSuccess:
		return "success"
	case event.OutcomeFailure:
		return "failure"
	}
	return ""
}

func actionText(a event.Action) string {
	switch a {
	case event.ActionPass:
		return "pass"
	case event.ActionBlock:
		return "block"
	}
	return ""
}

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func parseSeverity(v string) (detect.Severity, bool) {
	for i, n := range severityNames {
		if v == n {
			return detect.Severity(i + 1), true
		}
	}
	return 0, false
}

var statusNames = []store.Status{store.StatusOpen, store.StatusAck, store.StatusResolved}

// ---- coverage ----

// Freshness of one source. Unknown is never shown as fine.
const (
	FreshOK       = "fresh"    // received within its expected interval
	FreshStale    = "stale"    // late: past its expected interval
	FreshSilent   = "silent"   // past four expected intervals
	FreshNever    = "never"    // nothing received since it was configured
	FreshUnknown  = "unknown"  // no expected interval set, so lateness cannot be judged
	FreshDisabled = "disabled" // switched off by an admin
)

// freshness judges one source at now. stale is past one expected interval,
// silent past four. A receipt time in the future (clock skew) counts as now.
func freshness(src store.Source, last, now time.Time) string {
	switch {
	case !src.Enabled:
		return FreshDisabled
	case last.IsZero():
		return FreshNever
	case src.ExpectedEvery <= 0:
		return FreshUnknown
	}
	age := max(now.Sub(last), 0)
	switch {
	case age <= src.ExpectedEvery:
		return FreshOK
	case age <= 4*src.ExpectedEvery:
		return FreshStale
	}
	return FreshSilent
}

type coverageRow struct {
	ID          string
	Name        string
	Type        string
	Parsers     string
	State       string
	Every       string
	LastReceipt string
	Age         string
	Last        time.Time
	Events24h   uint64
	Totals      store.SourceCounter
	Enabled     bool
	Expected    time.Duration
	HTTP        bool
}

type coverageSummary struct {
	Fresh, Stale, Silent, Never, Unknown, Disabled, Total int
	Unconfigured                                          int // stats for sources no longer configured
}

func (c coverageSummary) Attention() int { return c.Stale + c.Silent + c.Never }

func buildCoverage(srcs []store.Source, stats []store.SourceStats, now time.Time) ([]coverageRow, coverageSummary) {
	byID := make(map[string]store.SourceStats, len(stats))
	for _, st := range stats {
		byID[st.Source] = st
	}
	var sum coverageSummary
	rows := make([]coverageRow, 0, len(srcs))
	for _, src := range srcs {
		st, ok := byID[src.ID]
		delete(byID, src.ID)
		last := st.LastReceipt
		if !ok {
			last = time.Time{}
		}
		state := freshness(src, last, now)
		switch state {
		case FreshOK:
			sum.Fresh++
		case FreshStale:
			sum.Stale++
		case FreshSilent:
			sum.Silent++
		case FreshNever:
			sum.Never++
		case FreshUnknown:
			sum.Unknown++
		case FreshDisabled:
			sum.Disabled++
		}
		rows = append(rows, coverageRow{ID: src.ID, Name: src.Name, Type: string(src.Type), Parsers: strings.Join(src.Parsers, ", "),
			State: state, Every: fmtEvery(src.ExpectedEvery), LastReceipt: fmtTime(last), Age: fmtAge(now, last), Last: last,
			Events24h: st.Events24h, Totals: st.Totals, Enabled: src.Enabled, Expected: src.ExpectedEvery,
			HTTP: src.Type == store.SourceHTTP})
	}
	sum.Total = len(srcs)
	sum.Unconfigured = len(byID)
	return rows, sum
}

// attrRow is one parser attribute as shown: a human label, the value (both
// untrusted text, shown through vis) and an optional fixed note.
type attrRow struct {
	Key   string
	Label string
	Value string
	Note  string
}

// Notes for parser attributes whose meaning is not obvious from the value.
const (
	noteAmbiguous    = "The line could be read more than one way (an injected address or field is possible), so no address or target was recorded from it."
	noteCandidates   = "Addresses the line offered. None was trusted, and none is credited with this event."
	noteFields       = "The raw field list, kept because it was ambiguous. Not trusted."
	noteUnconfirmed  = "The line does not say whether the sign-in succeeded. Stored as unknown, never as success."
	noteRepeat       = "rsyslog folded repeats of this line into one (message repeated N times). Failure rules count it as up to 100 failures."
	noteUserInvalid  = "Kept as given (sanitized), so an odd name cannot hide a failure."
	noteUserTruncate = "Shortened to the stored limit."
)

// attrRows labels parser attributes for people. Unknown keys are shown as
// they are. It also reports whether the event was marked ambiguous.
func attrRows(attrs []event.Attr) (rows []attrRow, ambiguous bool) {
	for _, a := range attrs {
		r := attrRow{Key: a.Key, Label: a.Key, Value: a.Value}
		switch a.Key {
		case "ambiguous":
			r.Label, r.Note = "Ambiguous line", noteAmbiguous
			if a.Value == "true" {
				r.Value, ambiguous = "yes", true
			}
		case "addr_candidates":
			r.Label, r.Note = "Address candidates (untrusted)", noteCandidates
		case "fields":
			r.Label, r.Note = "Raw fields (untrusted)", noteFields
		case "fields_truncated":
			r.Label = "Raw fields cut short"
			if a.Value == "true" {
				r.Value, r.Note = "yes", noteUserTruncate
			}
		case "user_invalid":
			r.Label = "User name"
			if a.Value == "true" {
				r.Value, r.Note = "not a valid user name", noteUserInvalid
			}
		case "user_truncated":
			r.Label = "User name"
			if a.Value == "true" {
				r.Value, r.Note = "cut short", noteUserTruncate
			}
		case "user_missing":
			r.Label = "User name"
			if a.Value == "true" {
				r.Value = "missing from the line"
			}
		case "outcome":
			r.Label = "Outcome"
			if a.Value == "unconfirmed" {
				r.Value, r.Note = "unconfirmed", noteUnconfirmed
			}
		case "repeat":
			r.Label = "Repeated"
			if n, ok := repeatCount(a.Value); ok {
				r.Value, r.Note = n+" more times", noteRepeat
			}
		}
		rows = append(rows, r)
	}
	return rows, ambiguous
}

// repeatCount accepts the parsers' repeat value: 1 to 7 plain digits.
func repeatCount(v string) (string, bool) {
	if len(v) < 1 || len(v) > 7 {
		return "", false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return "", false
		}
	}
	return v, true
}

// droppedTotal sums intake drops (records refused because the engine's
// queue was full) over every source's stored counters, configured or not.
// It saturates instead of wrapping.
func droppedTotal(stats []store.SourceStats) uint64 {
	var n uint64
	for _, st := range stats {
		if n+st.Totals.Dropped < n {
			return ^uint64(0)
		}
		n += st.Totals.Dropped
	}
	return n
}

// Freshness is the exported form of freshness, so other surfaces (the suite
// summary) classify sources exactly as the UI does.
func Freshness(src store.Source, last, now time.Time) string { return freshness(src, last, now) }
