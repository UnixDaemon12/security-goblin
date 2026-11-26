// Package filterlog parses pfSense and OPNsense firewall logs: the CSV
// "filterlog" packet log, and web GUI sign-in lines.
//
// The CSV grammar follows Netgate's "Raw Filter Log Format" documentation as
// remembered at the time of writing; it has not been checked against a
// release-pinned emitter or a native capture from any firmware. Fields whose
// exact shape is uncertain are marked UNCERTAIN below and are validated
// tolerantly but never guessed: a line that does not fit is Malformed and
// counted, never partly mapped.
//
// What this package does NOT guarantee:
//   - that a line came from a firewall at all. Source identity is the intake's
//     job; Host and App are claims copied from the syslog header.
//   - that pass/block reflects every packet. pf logs only rules with logging
//     on, and stateful rules log only the packet that creates state.
//   - that "remote" is the internet side. Direction is interface-relative
//     (see FilterParser.Parse).
//   - that an OPNsense line has the same meaning as a pfSense line. OPNsense
//     shares the format; both parsers share code and differ only in name.
package filterlog

import (
	"net/netip"
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// Limits. Bounds are checked before splitting and before any allocation.
const (
	// MaxLine is the longest CSV body accepted. Longer bodies are Malformed.
	MaxLine = 1024
	// maxFields is the size of the fixed split array. The longest documented
	// record (IPv4 TCP) has 29 fields.
	maxFields = 32
)

// Parser versions. Bump on any change to output for the same input.
const (
	PFSenseVersion  uint16 = 1
	OPNsenseVersion uint16 = 1
)

// Parser names.
const (
	PFSenseName  = "pfsense.filterlog"
	OPNsenseName = "opnsense.filterlog"
)

// FilterParser parses one filterlog CSV record. The zero value is not
// usable; use NewPFSense or NewOPNsense. It holds no mutable state and is
// safe for concurrent use.
type FilterParser struct {
	name    string
	version uint16
}

// NewPFSense returns the "pfsense.filterlog" parser.
func NewPFSense() FilterParser { return FilterParser{PFSenseName, PFSenseVersion} }

// NewOPNsense returns the "opnsense.filterlog" parser. OPNsense rule labels
// (hex strings) appear in the tracker position and are accepted there.
func NewOPNsense() FilterParser { return FilterParser{OPNsenseName, OPNsenseVersion} }

func (p FilterParser) Name() string    { return p.name }
func (p FilterParser) Version() uint16 { return p.version }

// packet is the validated content of one record. String fields are
// substrings of a single copy of the line.
type packet struct {
	action   event.Action
	reject   bool
	in       bool
	src, dst netip.Addr
	sport    uint16
	dport    uint16
	proto    string // canonical lower-case protocol name
	tracker  string
	iface    string
	reason   string
	tcpFlags string
	icmpType string
}

// Parse handles records whose syslog app is exactly "filterlog"; anything
// else is Unsupported so the next parser in the chain can try it.
//
// Mapping: Action pass -> ActionPass; block and reject -> ActionBlock, with
// Attr reject=true for reject. Direction "in" means the packet entered the
// logged interface, so RemoteAddr/RemotePort are the source and
// LocalAddr/LocalPort the destination; for "out" it is the other way round.
// On a WAN interface that makes Remote the internet side; on an internal
// interface Remote is the internal host that sent the packet. Attrs, in
// order: rule (tracker id, when present), iface, dir, reason, reject,
// tcp_flags, icmp_type.
//
// CARP and pfsync records, and pf actions that are not filter decisions
// (scrub, nat, rdr, binat, match), are Ignored.
func (p FilterParser) Parse(rec *parse.Record) (event.Event, parse.Result) {
	if rec == nil || rec.App != "filterlog" {
		return event.Event{}, parse.Unsupported
	}
	var pk packet
	if res := parseCSV(rec.Body, &pk); res != parse.Parsed {
		return event.Event{}, res
	}
	e := newBase(p.name, p.version, rec)
	e.Kind = event.FirewallPacket
	e.Action = pk.action
	e.Protocol = pk.proto
	if pk.in {
		e.RemoteAddr, e.RemotePort, e.LocalAddr, e.LocalPort = pk.src, pk.sport, pk.dst, pk.dport
	} else {
		e.RemoteAddr, e.RemotePort, e.LocalAddr, e.LocalPort = pk.dst, pk.dport, pk.src, pk.sport
	}
	attrs := make([]event.Attr, 0, 7)
	if pk.tracker != "" {
		attrs = append(attrs, event.Attr{Key: "rule", Value: pk.tracker})
	}
	dir := "out"
	if pk.in {
		dir = "in"
	}
	attrs = append(attrs,
		event.Attr{Key: "iface", Value: pk.iface},
		event.Attr{Key: "dir", Value: dir},
		event.Attr{Key: "reason", Value: pk.reason})
	if pk.reject {
		attrs = append(attrs, event.Attr{Key: "reject", Value: "true"})
	}
	if pk.tcpFlags != "" {
		attrs = append(attrs, event.Attr{Key: "tcp_flags", Value: pk.tcpFlags})
	}
	if pk.icmpType != "" {
		attrs = append(attrs, event.Attr{Key: "icmp_type", Value: pk.icmpType})
	}
	e.Attrs = attrs
	if e.Validate() != nil { // defence in depth; every field is pre-validated
		return event.Event{}, parse.Malformed
	}
	return e, parse.Parsed
}

// parseCSV validates one record into pk. It returns Parsed, Ignored or
// Malformed. It allocates exactly one string (the line copy) on success.
func parseCSV(body []byte, pk *packet) parse.Result {
	// A single trailing newline from a file tail is tolerated.
	if n := len(body); n > 0 && body[n-1] == '\n' {
		body = body[:n-1]
		if n := len(body); n > 0 && body[n-1] == '\r' {
			body = body[:n-1]
		}
	}
	if len(body) == 0 || len(body) > MaxLine {
		return parse.Malformed
	}
	commas := 0
	for _, c := range body {
		if c < 0x20 || c > 0x7e {
			return parse.Malformed
		}
		if c == ',' {
			commas++
			if commas >= maxFields {
				return parse.Malformed
			}
		}
	}
	if commas < 8 {
		return parse.Malformed
	}
	line := string(body)
	var f [maxFields]string
	nf, start := 0, 0
	for i := 0; i < len(line); i++ {
		if line[i] == ',' {
			f[nf] = line[start:i]
			nf++
			start = i + 1
		}
	}
	f[nf] = line[start:]
	nf++

	// Common header: rule, sub rule, anchor, tracker, interface, reason,
	// action, direction, ip version.
	if !isDec(f[0], 0xffffffff) || !optDec(f[1], 0xffffffff) ||
		!token(f[2], 0, 64, "_-./:") || // UNCERTAIN: anchor charset
		!token(f[3], 0, 64, "_-.") || // pfSense: decimal; OPNsense: hex label
		!token(f[4], 1, 32, "_-.") ||
		!token(f[5], 1, 24, "-") {
		return parse.Malformed
	}
	pk.tracker, pk.iface, pk.reason = f[3], f[4], f[5]
	switch f[6] {
	case "pass":
		pk.action = event.ActionPass
	case "block":
		pk.action = event.ActionBlock
	case "reject":
		pk.action, pk.reject = event.ActionBlock, true
	case "scrub", "nat", "rdr", "binat", "match": // UNCERTAIN: emitted at all
		return parse.Ignored
	default:
		return parse.Malformed
	}
	switch f[7] {
	case "in":
		pk.in = true
	case "out":
		pk.in = false
	default:
		return parse.Malformed
	}

	var family byte
	var protoID uint64
	var protoText, lenField, srcField, dstField string
	t := 0 // index of the first protocol-specific field
	fragment := false
	switch f[8] {
	case "4":
		// tos, ecn, ttl, id, offset, flags, proto id, proto text, then
		// length, src, dst.
		if nf < 20 {
			return parse.Malformed
		}
		var ok bool
		off, offOK := dec16(f[13])
		if !hexField(f[9], 2) && f[9] != "" || // UNCERTAIN: empty tos
			!token(f[10], 0, 8, "()") || // UNCERTAIN: ecn rendering
			!isDec(f[11], 0xff) || !isDec(f[12], 0xffff) || !offOK ||
			!token(f[14], 1, 8, "+") { // UNCERTAIN: flags "none", "DF", "MF", combined form
			return parse.Malformed
		}
		if protoID, ok = decUint(f[15], 0xff); !ok {
			return parse.Malformed
		}
		family, protoText, lenField, srcField, dstField, t = 4, f[16], f[17], f[18], f[19], 20
		fragment = off != 0
	case "6":
		// class, flow label, hop limit, proto text, proto id, then length,
		// src, dst.
		if nf < 17 {
			return parse.Malformed
		}
		var ok bool
		if !hexField(f[9], 2) || !hexField(f[10], 5) || !isDec(f[11], 0xff) {
			return parse.Malformed
		}
		if protoID, ok = decUint(f[13], 0xff); !ok {
			return parse.Malformed
		}
		family, protoText, lenField, srcField, dstField, t = 6, f[12], f[14], f[15], f[16], 17
	default:
		return parse.Malformed
	}
	if !token(protoText, 1, 16, "-_") || !isDec(lenField, 0xffff) {
		return parse.Malformed
	}
	var ok bool
	if pk.src, ok = addr(srcField, family); !ok {
		return parse.Malformed
	}
	if pk.dst, ok = addr(dstField, family); !ok {
		return parse.Malformed
	}

	proto, res := canonicalProto(family, protoID, protoText)
	if res != parse.Parsed {
		return res
	}
	pk.proto = proto
	tail := f[t:nf]
	if fragment && len(tail) == 0 {
		// UNCERTAIN: a non-first IPv4 fragment carries no transport header;
		// accept it without ports rather than inventing them.
		return parse.Parsed
	}
	switch proto {
	case "tcp":
		return parseTCP(tail, pk)
	case "udp":
		return parseUDP(tail, pk)
	case "icmp":
		return parseICMP(tail, pk)
	}
	// icmpv6 and other protocols: protocol-specific fields, if any, are
	// bounded by the field array and not interpreted. UNCERTAIN: pfSense
	// does not document an ICMPv6 tail.
	return parse.Parsed
}

// canonicalProto checks that protocol number and text agree for the
// protocols this parser interprets, and names the rest.
func canonicalProto(family byte, id uint64, text string) (string, parse.Result) {
	known := ""
	switch id {
	case 6:
		known = "tcp"
	case 17:
		known = "udp"
	case 1:
		known = "icmp"
	case 58:
		known = "icmpv6"
	case 112, 240: // CARP/VRRP, pfsync: cluster heartbeat noise
		return "", parse.Ignored
	}
	if known == "icmpv6" && strings.EqualFold(text, "ipv6-icmp") {
		text = "icmpv6"
	}
	if known != "" {
		if !strings.EqualFold(text, known) || known == "icmp" && family != 4 || known == "icmpv6" && family != 6 {
			return "", parse.Malformed
		}
		return known, parse.Parsed
	}
	for _, k := range [...]string{"tcp", "udp", "icmp", "icmpv6", "ipv6-icmp"} {
		if strings.EqualFold(text, k) {
			return "", parse.Malformed // well-known name with the wrong number
		}
	}
	return strings.ToLower(text), parse.Parsed
}

// parseTCP: srcport, dstport, datalen, flags, seq, ack, window, urg, options.
func parseTCP(f []string, pk *packet) parse.Result {
	if len(f) != 9 {
		return parse.Malformed
	}
	var ok1, ok2 bool
	pk.sport, ok1 = dec16(f[0])
	pk.dport, ok2 = dec16(f[1])
	if !ok1 || !ok2 || !isDec(f[2], 0xffff) || !tcpFlags(f[3]) ||
		!seqField(f[4]) || !optDec(f[5], 0xffffffff) ||
		!optDec(f[6], 0xffff) || !optDec(f[7], 0xffff) || len(f[8]) > 256 {
		return parse.Malformed
	}
	pk.tcpFlags = f[3]
	return parse.Parsed
}

// tcpFlags accepts up to 9 distinct letters from FSRPAUEWC (pf's rendering).
func tcpFlags(s string) bool {
	if len(s) > 9 {
		return false
	}
	var seen uint16
	for i := 0; i < len(s); i++ {
		b := strings.IndexByte("FSRPAUEWC", s[i])
		if b < 0 || seen&(1<<b) != 0 {
			return false
		}
		seen |= 1 << b
	}
	return true
}

// seqField accepts empty, N, or N:M (UNCERTAIN: range form seen in some
// pf renderings).
func seqField(s string) bool {
	if s == "" {
		return true
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		return isDec(s[:i], 0xffffffff) && isDec(s[i+1:], 0xffffffff)
	}
	return isDec(s, 0xffffffff)
}

// parseUDP: srcport, dstport, datalen.
func parseUDP(f []string, pk *packet) parse.Result {
	if len(f) != 3 {
		return parse.Malformed
	}
	var ok1, ok2 bool
	pk.sport, ok1 = dec16(f[0])
	pk.dport, ok2 = dec16(f[1])
	if !ok1 || !ok2 || !isDec(f[2], 0xffff) {
		return parse.Malformed
	}
	return parse.Parsed
}

// parseICMP: type, then type-specific fields. UNCERTAIN: the per-type field
// lists follow the documented BNF; unknown types carry a free description
// that is not interpreted.
func parseICMP(f []string, pk *packet) parse.Result {
	if len(f) == 0 || !token(f[0], 1, 16, "") {
		return parse.Malformed
	}
	pk.icmpType = f[0]
	a := f[1:]
	ok := true
	switch f[0] {
	case "request", "reply", "tstamp":
		ok = len(a) == 2 && isDec(a[0], 0xffff) && isDec(a[1], 0xffff)
	case "unreachproto":
		ok = len(a) == 2 && anyAddr(a[0]) && isDec(a[1], 0xff)
	case "unreachport":
		ok = len(a) == 3 && anyAddr(a[0]) && isDec(a[1], 0xff) && isDec(a[2], 0xffff)
	case "needfrag":
		ok = len(a) == 2 && anyAddr(a[0]) && isDec(a[1], 0xffff)
	case "tstampreply":
		ok = len(a) == 5 && isDec(a[0], 0xffff) && isDec(a[1], 0xffff) &&
			isDec(a[2], 0xffffffff) && isDec(a[3], 0xffffffff) && isDec(a[4], 0xffffffff)
	case "unreach", "timexceed", "paramprob", "redirect", "maskreply":
		ok = len(a) == 1
	}
	if !ok {
		return parse.Malformed
	}
	return parse.Parsed
}

func anyAddr(s string) bool {
	_, ok := addr(s, 4)
	return ok
}
