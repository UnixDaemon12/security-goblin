// Package syslog splits a syslog header (RFC 5424, RFC 3164/BSD and common
// variants) from one already-framed line and fills a parse.Record.
//
// ParseHeader is a pure function over untrusted bytes: it never panics, never
// allocates more than one string per call (host, app and pid share one
// backing string), and leaves Body as a sub-slice of the input line.
//
// What is NOT guaranteed:
//   - Header fields (timestamp, host, app, pid, facility, severity) are claims
//     made by the sender. Nothing here authenticates them; source identity
//     comes from the transport (see package intake), never from the header.
//   - Unusual or ambiguous headers are not guessed at. When a header cannot be
//     recognised, Facility and Severity are -1, Host/App/PID are empty,
//     Timestamp is zero and Body is the whole line, so that no content is lost.
//   - RFC 3164 timestamps carry no year and no zone. The year is inferred from
//     rec.Received (which the caller must set first) and the time is taken as
//     UTC. The inferred time is never more than 24 hours after rec.Received:
//     of the previous, current and next year, the latest that satisfies this
//     is chosen. If rec.Received is zero, a BSD timestamp is left zero.
//   - Explicit-year timestamps (RFC 5424, ISO 8601 from rsyslog templates) are
//     returned as sent (converted to UTC); they are not clamped.
//   - Fields longer than MaxHost, MaxApp or MaxPID make the header
//     unrecognised (fail closed) rather than being truncated.
//   - MSGID and structured data of RFC 5424 are validated and skipped; they are
//     not exposed.
//   - RFC 3164 host detection is a heuristic. The token after the timestamp
//     is the host unless it is a tag ("name[pid]:") or cannot be a host name
//     (it starts a CEF/LEEF record or contains '|', ',' or '='); a sender
//     that omits the host and starts its message with an ordinary word still
//     loses that word to Host.
package syslog

import (
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// Field bounds. A header with a longer field is treated as unrecognised.
const (
	MaxHost  = 128
	MaxApp   = 128
	MaxPID   = 32
	maxMsgID = 32
	maxSDEl  = 64 // structured-data elements per message
	maxSDNm  = 32 // SD-NAME / PARAM-NAME length (RFC 5424)
	maxPRI   = 191
	futureOK = 24 * time.Hour
)

// ParseHeader parses the syslog header at the start of line and fills
// rec.Timestamp, Host, App, PID, Facility, Severity and Body. It does not
// touch rec.Source, Received, Epoch, Seq or Line. rec.Received should be set
// before calling so that RFC 3164 years can be inferred.
//
// A trailing CR/LF is not stripped here; framing is the caller's job.
func ParseHeader(line []byte, rec *parse.Record) {
	unrecognised(line, rec)
	pri, p, hasPRI := parsePRI(line)
	if hasPRI && p+1 < len(line) && line[p] == '1' && line[p+1] == ' ' {
		if !parse5424(line, p+2, pri, rec) {
			unrecognised(line, rec)
		}
		return
	}
	parse3164(line, p, pri, hasPRI, rec)
}

func unrecognised(line []byte, rec *parse.Record) {
	rec.Timestamp = time.Time{}
	rec.Host, rec.App, rec.PID = "", "", ""
	rec.Facility, rec.Severity = -1, -1
	rec.Body = line
}

func setPRI(rec *parse.Record, pri int) {
	rec.Facility, rec.Severity = pri>>3, pri&7
}

// parsePRI reads "<N>" with 1..3 digits and N <= 191.
func parsePRI(b []byte) (pri, next int, ok bool) {
	if len(b) < 3 || b[0] != '<' {
		return 0, 0, false
	}
	v, i := 0, 1
	for ; i < len(b) && i <= 3 && isDigit(b[i]); i++ {
		v = v*10 + int(b[i]-'0')
	}
	if i == 1 || i >= len(b) || b[i] != '>' || v > maxPRI {
		return 0, 0, false
	}
	return v, i + 1, true
}

// ---------- RFC 5424 ----------

func parse5424(b []byte, p int, pri int, rec *parse.Record) bool {
	// TIMESTAMP
	var ts time.Time
	if p < len(b) && b[p] == '-' {
		p++
	} else {
		t, n, ok := parseISO(b[p:], true)
		if !ok {
			return false
		}
		ts, p = t, p+n
	}
	host, p, ok := field5424(b, p, MaxHost)
	if !ok {
		return false
	}
	app, p, ok := field5424(b, p, MaxApp)
	if !ok {
		return false
	}
	pid, p, ok := field5424(b, p, MaxPID)
	if !ok {
		return false
	}
	_, p, ok = field5424(b, p, maxMsgID)
	if !ok {
		return false
	}
	// SP STRUCTURED-DATA
	if p >= len(b) || b[p] != ' ' {
		return false
	}
	p++
	if p >= len(b) {
		return false
	}
	if b[p] == '-' {
		p++
	} else if p, ok = skipSD(b, p); !ok {
		return false
	}
	// [SP MSG]
	var body []byte
	switch {
	case p == len(b):
		body = b[p:]
	case b[p] == ' ':
		body = b[p+1:]
		if len(body) >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF {
			body = body[3:]
		}
	default:
		return false
	}
	setPRI(rec, pri)
	rec.Timestamp = ts
	setStrings(rec, host, app, pid)
	rec.Body = body
	return true
}

// field5424 reads SP followed by "-" (empty) or 1..max PRINTUSASCII bytes.
func field5424(b []byte, p, max int) ([]byte, int, bool) {
	if p >= len(b) || b[p] != ' ' {
		return nil, p, false
	}
	p++
	s := p
	for p < len(b) && b[p] > 32 && b[p] < 127 {
		p++
	}
	n := p - s
	if n == 0 || n > max {
		return nil, p, false
	}
	if n == 1 && b[s] == '-' {
		return nil, p, true
	}
	return b[s:p], p, true
}

// skipSD validates one or more SD-ELEMENTs starting at b[p]=='['.
func skipSD(b []byte, p int) (int, bool) {
	els := 0
	for p < len(b) && b[p] == '[' {
		els++
		if els > maxSDEl {
			return p, false
		}
		p++
		var ok bool
		if p, ok = sdName(b, p); !ok {
			return p, false
		}
		for {
			if p >= len(b) {
				return p, false
			}
			if b[p] == ']' {
				p++
				break
			}
			if b[p] != ' ' {
				return p, false
			}
			p++
			if p, ok = sdName(b, p); !ok {
				return p, false
			}
			if p+1 >= len(b) || b[p] != '=' || b[p+1] != '"' {
				return p, false
			}
			p += 2
			closed := false
			for p < len(b) {
				c := b[p]
				if c == '\\' {
					p += 2
					continue
				}
				p++
				if c == '"' {
					closed = true
					break
				}
			}
			if !closed {
				return p, false
			}
		}
	}
	return p, els > 0
}

func sdName(b []byte, p int) (int, bool) {
	s := p
	for p < len(b) {
		c := b[p]
		if c <= 32 || c >= 127 || c == '=' || c == ']' || c == '"' {
			break
		}
		p++
	}
	return p, p > s && p-s <= maxSDNm
}

// ---------- RFC 3164 / BSD and variants ----------

func parse3164(b []byte, p int, pri int, hasPRI bool, rec *parse.Record) {
	ts, n, ok := parseBSD(b[p:], rec.Received)
	if !ok {
		ts, n, ok = parseISO(b[p:], false)
	}
	if !ok {
		if !hasPRI {
			return // nothing recognisable: leave unrecognised
		}
		// "<PRI>TAG[PID]: MSG" or "<PRI>MSG" without a timestamp.
		setPRI(rec, pri)
		if app, pid, bs, ok := parseTag(b, p); ok {
			setStrings(rec, nil, app, pid)
			rec.Body = b[bs:]
		} else {
			rec.Body = b[p:]
		}
		return
	}
	p += n
	if p < len(b) && b[p] != ' ' {
		// Timestamp glued to something else: not a header we recognise.
		return
	}
	if hasPRI {
		setPRI(rec, pri)
	}
	rec.Timestamp = ts
	if p < len(b) {
		p++ // the single SP after the timestamp
	}
	// Missing host: the first token is already a tag.
	if app, pid, bs, ok := parseTag(b, p); ok {
		setStrings(rec, nil, app, pid)
		rec.Body = b[bs:]
		return
	}
	hs := p
	for p < len(b) && b[p] > 32 && b[p] < 127 {
		p++
	}
	if p == hs || p-hs > MaxHost || (p < len(b) && b[p] != ' ') || !hostToken(b[hs:p]) {
		rec.Body = b[hs:]
		return
	}
	host := b[hs:p]
	if p < len(b) {
		p++
	}
	if app, pid, bs, ok := parseTag(b, p); ok {
		setStrings(rec, host, app, pid)
		rec.Body = b[bs:]
		return
	}
	setStrings(rec, host, nil, nil)
	rec.Body = b[p:]
}

// hostToken reports whether a token after an RFC 3164 timestamp can be a
// host name. Senders that omit the host start the body right there, so a
// token that starts a CEF/LEEF record or contains '|', ',' or '=' (CEF
// headers, pfSense filterlog CSV, key=value bodies) is message text, never
// a host. Everything else keeps the historical meaning (first token = host).
func hostToken(t []byte) bool {
	if hasPrefixFold(t, "cef:") || hasPrefixFold(t, "leef:") {
		return false
	}
	for _, c := range t {
		if c == '|' || c == ',' || c == '=' {
			return false
		}
	}
	return true
}

func hasPrefixFold(b []byte, lower string) bool {
	if len(b) < len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// parseTag reads "NAME: " or "NAME[PID]: " at b[p]. The colon must be followed
// by SP or end of line, so IPv6 host names are not mistaken for tags.
// It returns the body start (after the colon and one optional SP).
func parseTag(b []byte, p int) (app, pid []byte, body int, ok bool) {
	s := p
	for p < len(b) {
		c := b[p]
		if c <= 32 || c >= 127 || c == ':' || c == '[' || c == ']' {
			break
		}
		p++
	}
	if p == s || p-s > MaxApp || p >= len(b) {
		return nil, nil, 0, false
	}
	app = b[s:p]
	if b[p] == '[' {
		p++
		ps := p
		for p < len(b) && b[p] > 32 && b[p] < 127 && b[p] != ']' && b[p] != '[' {
			p++
		}
		if p == ps || p-ps > MaxPID || p >= len(b) || b[p] != ']' {
			return nil, nil, 0, false
		}
		pid = b[ps:p]
		p++
	}
	if p >= len(b) || b[p] != ':' {
		return nil, nil, 0, false
	}
	p++
	if p < len(b) {
		if b[p] != ' ' {
			return nil, nil, 0, false
		}
		p++
	}
	return app, pid, p, true
}

var months = [12][3]byte{{'J', 'a', 'n'}, {'F', 'e', 'b'}, {'M', 'a', 'r'}, {'A', 'p', 'r'}, {'M', 'a', 'y'}, {'J', 'u', 'n'},
	{'J', 'u', 'l'}, {'A', 'u', 'g'}, {'S', 'e', 'p'}, {'O', 'c', 't'}, {'N', 'o', 'v'}, {'D', 'e', 'c'}}

// parseBSD reads "Mmm dd hh:mm:ss[.frac]" (day may be space padded or one
// digit). It returns the number of bytes consumed.
func parseBSD(b []byte, recv time.Time) (time.Time, int, bool) {
	if len(b) < 14 {
		return time.Time{}, 0, false
	}
	mon := 0
	for i := range months {
		if b[0] == months[i][0] && b[1] == months[i][1] && b[2] == months[i][2] {
			mon = i + 1
			break
		}
	}
	if mon == 0 || b[3] != ' ' {
		return time.Time{}, 0, false
	}
	p := 4
	if b[p] == ' ' {
		p++
	}
	day, n := digits(b[p:], 2)
	if n == 0 {
		return time.Time{}, 0, false
	}
	p += n
	if p >= len(b) || b[p] != ' ' {
		return time.Time{}, 0, false
	}
	p++
	h, m, s, n, ok := clock(b[p:])
	if !ok {
		return time.Time{}, 0, false
	}
	p += n
	nsec, n := frac(b[p:])
	p += n
	if day < 1 || day > 31 {
		return time.Time{}, 0, false
	}
	if recv.IsZero() {
		return time.Time{}, p, true
	}
	t, ok := inferYear(mon, day, h, m, s, nsec, recv)
	if !ok {
		return time.Time{}, p, true // header shape fine; time unknowable
	}
	return t, p, true
}

func inferYear(mon, day, h, m, s, nsec int, recv time.Time) (time.Time, bool) {
	r := recv.UTC()
	limit := r.Add(futureOK)
	for y := r.Year() + 1; y >= r.Year()-1; y-- {
		t := time.Date(y, time.Month(mon), day, h, m, s, nsec, time.UTC)
		if t.Day() != day {
			continue // e.g. Feb 29 in a non-leap year
		}
		if !t.After(limit) {
			return t, true
		}
	}
	return time.Time{}, false
}

// parseISO reads "YYYY-MM-DDThh:mm:ss[.frac](Z|±hh:mm)". When needOffset is
// false a missing zone means UTC. It returns the time in UTC.
func parseISO(b []byte, needOffset bool) (time.Time, int, bool) {
	if len(b) < 19 || b[4] != '-' || b[7] != '-' || (b[10] != 'T' && b[10] != 't') {
		return time.Time{}, 0, false
	}
	y, n1 := digits(b[0:4], 4)
	mo, n2 := digits(b[5:7], 2)
	d, n3 := digits(b[8:10], 2)
	if n1 != 4 || n2 != 2 || n3 != 2 || mo < 1 || mo > 12 || d < 1 || d > 31 {
		return time.Time{}, 0, false
	}
	h, m, s, n, ok := clock(b[11:])
	if !ok || n != 8 {
		return time.Time{}, 0, false
	}
	p := 19
	nsec, n := frac(b[p:])
	p += n
	off := 0
	switch {
	case p < len(b) && (b[p] == 'Z' || b[p] == 'z'):
		p++
	case p+5 < len(b) && (b[p] == '+' || b[p] == '-') && b[p+3] == ':':
		oh, k1 := digits(b[p+1:p+3], 2)
		om, k2 := digits(b[p+4:p+6], 2)
		if k1 != 2 || k2 != 2 || oh > 23 || om > 59 {
			return time.Time{}, 0, false
		}
		off = (oh*60 + om) * 60
		if b[p] == '-' {
			off = -off
		}
		p += 6
	default:
		if needOffset {
			return time.Time{}, 0, false
		}
	}
	t := time.Date(y, time.Month(mo), d, h, m, s, nsec, time.UTC)
	if t.Day() != d {
		return time.Time{}, 0, false
	}
	return t.Add(-time.Duration(off) * time.Second), p, true
}

// clock reads "hh:mm:ss" (exactly 8 bytes). A leap second 60 is read as 59.
func clock(b []byte) (h, m, s, n int, ok bool) {
	if len(b) < 8 || b[2] != ':' || b[5] != ':' {
		return
	}
	var k1, k2, k3 int
	h, k1 = digits(b[0:2], 2)
	m, k2 = digits(b[3:5], 2)
	s, k3 = digits(b[6:8], 2)
	if k1 != 2 || k2 != 2 || k3 != 2 || h > 23 || m > 59 || s > 60 {
		return 0, 0, 0, 0, false
	}
	if s == 60 {
		s = 59
	}
	return h, m, s, 8, true
}

// frac reads ".d{1,9}" and returns nanoseconds. Extra digits beyond nine are
// consumed and ignored (bounded by the line).
func frac(b []byte) (int, int) {
	if len(b) < 2 || b[0] != '.' || !isDigit(b[1]) {
		return 0, 0
	}
	ns, i, k := 0, 1, 0
	for ; i < len(b) && isDigit(b[i]); i++ {
		if k < 9 {
			ns = ns*10 + int(b[i]-'0')
			k++
		}
	}
	for ; k < 9; k++ {
		ns *= 10
	}
	return ns, i
}

func digits(b []byte, max int) (int, int) {
	v, i := 0, 0
	for ; i < len(b) && i < max && isDigit(b[i]); i++ {
		v = v*10 + int(b[i]-'0')
	}
	return v, i
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// setStrings stores host, app and pid using one shared allocation.
func setStrings(rec *parse.Record, host, app, pid []byte) {
	total := len(host) + len(app) + len(pid)
	if total == 0 {
		rec.Host, rec.App, rec.PID = "", "", ""
		return
	}
	var buf [MaxHost + MaxApp + MaxPID]byte
	n := copy(buf[:], host)
	n += copy(buf[n:], app)
	copy(buf[n:], pid)
	s := string(buf[:total])
	h, a := len(host), len(host)+len(app)
	rec.Host, rec.App, rec.PID = s[:h], s[h:a], s[a:]
}
