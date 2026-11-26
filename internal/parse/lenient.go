package parse

import (
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// FailureSubject turns an attacker-chosen account name from a sign-in
// FAILURE line into a storable Subject: sanitized (controls, bidi and
// invisible runes become '?') and cut to event.MaxTextLen bytes on a rune
// boundary. truncated reports the cut. Parsers use it so that odd names
// never turn a failure into a Malformed count; success lines keep strict
// validation instead.
func FailureSubject(raw string) (subject string, truncated bool) {
	if len(raw) > 4*event.MaxTextLen {
		raw = raw[:4*event.MaxTextLen] // bound work; SanitizeText cuts further
	}
	s := event.SanitizeText(raw)
	return s, len(raw) > len(s) && len(raw) > event.MaxTextLen
}

// UnwrapRepeat removes rsyslog's "message repeated N times: [ MSG]" wrapper
// (RepeatedMsgReduction) and returns MSG and N (1..7 digits). Without the
// wrapper it returns s and "". The wrapper line stands for N further
// occurrences of MSG after the one logged before it; parsers record N in
// Attr "repeat" so detection rules can weight the event.
func UnwrapRepeat(s string) (msg, count string) {
	r, ok := strings.CutPrefix(s, "message repeated ")
	if !ok {
		return s, ""
	}
	i := strings.Index(r, " times: [")
	if i < 1 || i > 7 || !strings.HasSuffix(r, "]") {
		return s, ""
	}
	for k := 0; k < i; k++ {
		if r[k] < '0' || r[k] > '9' {
			return s, ""
		}
	}
	inner := r[i+len(" times: [") : len(r)-1]
	return strings.TrimPrefix(inner, " "), r[:i]
}
