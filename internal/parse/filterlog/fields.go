package filterlog

import (
	"crypto/sha256"
	"net/netip"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// Field validators. All of them take a substring of an already
// charset-checked line, never allocate, and never accept a sign, whitespace,
// or an empty value unless the name says "opt".

// decUint parses 1..maxDigits ASCII decimal digits into a value <= max.
func decUint(s string, max uint64) (uint64, bool) {
	if len(s) == 0 || len(s) > 20 {
		return 0, false
	}
	var v uint64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		d := uint64(c - '0')
		if v > (max-d)/10 {
			return 0, false
		}
		v = v*10 + d
	}
	return v, true
}

func dec16(s string) (uint16, bool) {
	v, ok := decUint(s, 0xffff)
	return uint16(v), ok
}

func isDec(s string, max uint64) bool { _, ok := decUint(s, max); return ok }

func optDec(s string, max uint64) bool { return s == "" || isDec(s, max) }

// hexByte accepts "0x" followed by 1..maxDigits hex digits.
func hexField(s string, maxDigits int) bool {
	if len(s) < 3 || s[0] != '0' || (s[1] != 'x' && s[1] != 'X') || len(s)-2 > maxDigits {
		return false
	}
	for i := 2; i < len(s); i++ {
		if !isHex(s[i]) {
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// token accepts minLen..maxLen bytes of [A-Za-z0-9] plus the extra bytes.
func token(s string, minLen, maxLen int, extra string) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
outer:
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isAlnum(c) {
			continue
		}
		for j := 0; j < len(extra); j++ {
			if c == extra[j] {
				continue outer
			}
		}
		return false
	}
	return true
}

// addr parses an address of the given family (4 or 6). Zones are refused:
// filterlog never prints them and they would carry free text.
func addr(s string, family byte) (netip.Addr, bool) {
	if len(s) < 2 || len(s) > 45 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	if family == 4 && !a.Is4() || family == 6 && !a.Is6() {
		return netip.Addr{}, false
	}
	return a, true
}

// newBase is parse.Base (taking the name and version directly, so no
// interface conversion allocates) with a zero-allocation fast path for host and app
// strings that are already clean printable ASCII. TestNewBaseMatchesContract
// pins it to parse.Base for clean and hostile inputs, so the two cannot
// drift silently.
func newBase(name string, version uint16, rec *parse.Record) event.Event {
	sum := sha256.Sum256(rec.Line)
	return event.Event{
		Source:        rec.Source,
		Received:      rec.Received,
		Observed:      rec.Timestamp,
		Host:          cleanText(rec.Host),
		App:           cleanText(rec.App),
		Parser:        name,
		ParserVersion: version,
		RawSHA256:     sum,
		SourceEventID: parse.EventID(rec.Epoch, rec.Seq, sum),
	}
}

func cleanText(s string) string {
	if len(s) <= event.MaxTextLen {
		ok := true
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] > 0x7e {
				ok = false
				break
			}
		}
		if ok {
			return s
		}
	}
	return event.SanitizeText(s)
}
