// Package unifi parses UniFi Network CEF syslog ("unifi.cef").
//
// UniFi Network 9.x exports SIEM events as
//
//	CEF:0|Ubiquiti|UniFi Network|<version>|<signature id>|<name>|<severity>|<extension>
//
// The bounded CEF splitter and extension parser live in cef.go; the UniFi
// field names and event classes live in mapping.go, the only file to edit
// when a real capture shows different names.
//
// What this package does NOT guarantee:
//   - origin: a CEF line can be sent by anyone who can reach the syslog
//     listener. Source identity is the intake's job.
//   - completeness: unknown signatures are Ignored (counted), and a class
//     that cannot be mapped without guessing is Malformed (counted).
//   - accuracy of inferred mappings: only signature 544 is confirmed against
//     the vendor's published example; see mapping.go.
//   - direction for firewall events: CEF src/dst are packet source and
//     destination, so RemoteAddr is src and LocalAddr is dst. For outbound
//     traffic that makes the internal host "remote".
//   - the controller clock: Observed is the syslog header time; CEF rt/end
//     fields are not read.
package unifi

import (
	"bytes"
	"net/netip"
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// Version 3: a sign-in record with a duplicated extension key is kept as
// ambiguous (no address) instead of Malformed; see Parse.
// Version 4: a damaged sign-in failure (repeated category or sub-category,
// or more than MaxPairs pairs) is kept as an ambiguous failure with attr
// damaged=<reason> instead of Malformed; see Parse.
const (
	Name           = "unifi.cef"
	Version uint16 = 4
)

// Parser is the "unifi.cef" parser. It holds no state and is safe for
// concurrent use.
type Parser struct{}

// New returns the "unifi.cef" parser.
func New() Parser { return Parser{} }

func (Parser) Name() string    { return Name }
func (Parser) Version() uint16 { return Version }

// cefBody returns the CEF record from a syslog Record. Intake normally
// leaves "CEF:0|..." in the body; an RFC 3164 tag parser may instead split
// it into app "CEF" and body "0|...", which is accepted too (the record is
// reassembled with one bounded allocation on that path only).
func cefBody(rec *parse.Record) ([]byte, bool) {
	b := bytes.TrimRight(rec.Body, "\r\n")
	if bytes.HasPrefix(b, []byte("CEF:")) {
		return b, true
	}
	if rec.App == "CEF" && len(b) >= 2 && b[0] >= '0' && b[0] <= '9' {
		if len(b)+4 > MaxRecord {
			return nil, false
		}
		out := make([]byte, 0, len(b)+4)
		return append(append(out, "CEF:"...), b...), true
	}
	return nil, false
}

// Parse maps one CEF record. Results:
//   - Unsupported: not CEF, or CEF from another vendor/product or an
//     unsupported product major version (only 9 and 10 are accepted;
//     UNCERTAIN whether 10.x keeps the 9.x field names).
//   - Malformed: CEF that breaks the header/extension grammar or limits, an
//     invalid severity, address, port or protocol, a duplicate key (except
//     on sign-ins, below), a sign-in success without a valid admin name, or
//     a firewall event whose action cannot be determined.
//
// Duplicate keys: a repeated key usually means an attacker-chosen value
// (such as the user name of a failed sign-in) was not escaped and smuggled
// " key=value" in. Refusing the whole record would let that attacker hide
// the failure, so a sign-in record is kept with Attr ambiguous=true and no
// address (which value is real cannot be told), and still counts by
// subject (the first value). A duplicated user key on a success (whose
// account it is is in doubt), and duplicates on config or firewall records
// stay Malformed.
//
// Damaged records: a repeated category or sub-category, or more than
// MaxPairs pairs (only the first MaxPairs are read), leaves the class in
// doubt. Such a record is kept only when it is still recognisable as a
// sign-in that did not succeed (see damagedClass): it becomes an ambiguous
// failure (or unconfirmed outcome) with attr damaged=duplicate_class or
// damaged=too_many_pairs and no address. Every other damaged record,
// successes included, stays Malformed: damage never makes a success.
//
// Sign-in outcomes fail closed (see adminAuthClass): failures and sign-ins
// whose outcome the name does not state (OutcomeUnknown, attr
// outcome=unconfirmed) are kept even with a missing or oversize admin name
// (attr user_missing / user_truncated), never reported as success.
//   - Ignored: ClassIgnore and unknown signatures (use Classify to count by
//     class).
func (p Parser) Parse(rec *parse.Record) (event.Event, parse.Result) {
	if rec == nil {
		return event.Event{}, parse.Unsupported
	}
	body, ok := cefBody(rec)
	if !ok {
		return event.Event{}, parse.Unsupported
	}
	var x Extension
	h, class, damage, res := decode(body, &x)
	if res != parse.Parsed {
		return event.Event{}, res
	}
	ambiguous := damage != ""
	if !ambiguous {
		if ambiguous, res = dupPolicy(class, &x); res != parse.Parsed {
			return event.Event{}, res
		}
	}
	switch class {
	case ClassAuthSuccess, ClassAuthFailure, ClassAuthUnknown, ClassConfig, ClassFirewall:
	default:
		return event.Event{}, parse.Ignored
	}
	e := parse.Base(p, rec)
	var attrs [event.MaxAttrs]event.Attr
	na := 0
	add := func(k, v string) {
		if v != "" && na < len(attrs) {
			attrs[na] = event.Attr{Key: k, Value: v}
			na++
		}
	}
	if ambiguous {
		add("ambiguous", "true") // first, so the attribute cap never drops it
	}
	add("damaged", damage)
	add("sig", attrText(h.SignatureID))
	add("name", attrText(h.Name))
	add("severity", attrText(h.Severity))
	if v, ok := x.Get(keySubCategory); ok {
		add("subcategory", attrText(v))
	}
	if v, ok := x.Get(keyHost); ok {
		add("unifi_host", attrText(v))
	}

	switch class {
	case ClassAuthSuccess, ClassAuthFailure, ClassAuthUnknown:
		e.Kind = event.AuthAttempt
		switch class {
		case ClassAuthSuccess:
			e.Outcome = event.OutcomeSuccess
			user, ok := firstText(&x, userKeys)
			if !ok || user == "" {
				return event.Event{}, parse.Malformed
			}
			e.Subject = user
		default:
			// Failures (and unconfirmed outcomes) carry attacker-chosen
			// names; they are kept with a sanitized, truncated subject so
			// odd names cannot hide them behind a Malformed count.
			e.Outcome = event.OutcomeFailure
			if class == ClassAuthUnknown {
				e.Outcome = event.OutcomeUnknown
				add("outcome", "unconfirmed")
			}
			user, state := lenientText(&x, userKeys)
			e.Subject = user
			switch state {
			case userMissing:
				add("user_missing", "true")
			case userTruncated:
				add("user_truncated", "true")
			}
		}
		if !ambiguous {
			if e.RemoteAddr, ok = firstAddr(&x, clientAddrs); !ok {
				return event.Event{}, parse.Malformed
			}
		}
		if v, ok := x.Get(keyAccess); ok {
			add("method", attrText(v))
		}
	case ClassConfig:
		e.Kind = event.ConfigChange
		if user, ok := firstText(&x, userKeys); ok {
			e.Subject = user
		}
		if e.RemoteAddr, ok = firstAddr(&x, clientAddrs); !ok {
			return event.Event{}, parse.Malformed
		}
		if v, ok := x.Get(keyMsg); ok {
			add("msg", attrText(v))
		}
	case ClassFirewall:
		e.Kind = event.FirewallPacket
		block, ok := firewallAction(&x, h.Name)
		if !ok {
			return event.Event{}, parse.Malformed
		}
		e.Action = event.ActionPass
		if block {
			e.Action = event.ActionBlock
		}
		var okS, okD, okSp, okDp, okP bool
		e.RemoteAddr, okS = optAddr(&x, keySrc)
		e.LocalAddr, okD = optAddr(&x, keyDst)
		e.RemotePort, okSp = optPort(&x, keySpt)
		e.LocalPort, okDp = optPort(&x, keyDpt)
		e.Protocol, okP = optProto(&x)
		if !okS || !okD || !okSp || !okDp || !okP {
			return event.Event{}, parse.Malformed
		}
		if v, ok := firstRaw(&x, ruleKeys); ok {
			add("rule", attrText(v))
		}
	}
	if na > 0 {
		e.Attrs = append([]event.Attr(nil), attrs[:na]...)
	}
	if e.Validate() != nil {
		return event.Event{}, parse.Malformed
	}
	return e, parse.Parsed
}

// Classify reports the class of a CEF record without building an event,
// for per-class counters. It returns ClassUnknown with ok=false when the
// record is not a valid, supported UniFi CEF record.
func Classify(rec *parse.Record) (c Class, ok bool) {
	if rec == nil {
		return ClassUnknown, false
	}
	body, ok := cefBody(rec)
	if !ok {
		return ClassUnknown, false
	}
	var x Extension
	_, class, damage, res := decode(body, &x)
	if res != parse.Parsed {
		return ClassUnknown, false
	}
	if damage != "" {
		return class, true
	}
	if _, res := dupPolicy(class, &x); res != parse.Parsed {
		return ClassUnknown, false
	}
	return class, true
}

// dupPolicy decides what a record with duplicate extension keys becomes
// (see Parse): ambiguous=true keeps a sign-in without an address; a result
// other than Parsed refuses the record.
func dupPolicy(class Class, x *Extension) (ambiguous bool, res parse.Result) {
	if !x.HasDuplicates() {
		return false, parse.Parsed
	}
	// A repeated category or sub-category never reaches here: decode
	// handles it as damage.
	switch class {
	case ClassAuthFailure, ClassAuthUnknown:
		return true, parse.Parsed
	case ClassAuthSuccess:
		for _, k := range userKeys {
			if x.Duplicated(k) {
				return false, parse.Malformed
			}
		}
		return true, parse.Parsed
	case ClassIgnore, ClassUnknown:
		return false, parse.Parsed
	}
	return false, parse.Malformed
}

// Damage reasons (attr damaged): the class of the record is in doubt.
const (
	damageDupClass = "duplicate_class"
	damageTooMany  = "too_many_pairs"
)

// decode splits and validates the header and extension and classifies the
// record. damage is non-empty for a damaged record that is still a sign-in
// that did not succeed (see damagedClass); a damaged record that is not is
// Malformed.
func decode(body []byte, x *Extension) (h Header, class Class, damage string, res parse.Result) {
	h, ext, err := SplitHeader(body)
	switch err {
	case nil:
	case ErrNotCEF:
		return Header{}, 0, "", parse.Unsupported
	default:
		return Header{}, 0, "", parse.Malformed
	}
	if !FieldEqual(h.Version, "0") || !FieldEqual(h.Vendor, "Ubiquiti") || !FieldEqual(h.Product, "UniFi Network") {
		return Header{}, 0, "", parse.Unsupported
	}
	switch supportedVersion(h.DeviceVersion) {
	case verUnsupported:
		return Header{}, 0, "", parse.Unsupported
	case verMalformed:
		return Header{}, 0, "", parse.Malformed
	}
	if !validSig(h.SignatureID) || !validSeverity(h.Severity) || len(h.Name) == 0 || len(h.Name) > 512 {
		return Header{}, 0, "", parse.Malformed
	}
	overflow, err := parseExtensionDup(ext, x)
	if err != nil {
		return Header{}, 0, "", parse.Malformed
	}
	switch {
	case x.Duplicated(keyCategory) || x.Duplicated(keySubCategory):
		damage = damageDupClass
	case overflow:
		damage = damageTooMany
	}
	if damage != "" {
		c, ok := damagedClass(h, x, overflow)
		if !ok {
			return Header{}, 0, "", parse.Malformed
		}
		return h, c, damage, parse.Parsed
	}
	cat, _ := x.Get(keyCategory)
	sub, _ := x.Get(keySubCategory)
	class, _ = classify(h.SignatureID, h.Name, cat, sub)
	return h, class, "", parse.Parsed
}

// damagedClass classifies a damaged record (repeated category or
// sub-category, or overflow past MaxPairs). It is still a sign-in that did
// not succeed when the vendor-written header name has sign-in failure (or
// outcome-less sign-in) wording, the signature is not the confirmed
// success 544, and some occurrence of the category is System and of the
// sub-category is Admin. On overflow a class key missing from the kept
// pairs may have been pushed out, so absent counts as a match then. Header
// fields are written by UniFi, not by the user, so they cannot be forged
// through the admin name. ok=false: not recognisable, Malformed.
func damagedClass(h Header, x *Extension, overflow bool) (Class, bool) {
	if string(h.SignatureID) == "544" {
		return ClassUnknown, false
	}
	c, ok := adminAuthClass(h.Name)
	if !ok || (c != ClassAuthFailure && c != ClassAuthUnknown) {
		return ClassUnknown, false
	}
	if !anyValueFold(x, keyCategory, "System", overflow) || !anyValueFold(x, keySubCategory, "Admin", overflow) {
		return ClassUnknown, false
	}
	return c, true
}

// anyValueFold reports whether some occurrence of key equals want (ASCII
// case-insensitive), or, when absentOK, whether key is absent.
func anyValueFold(x *Extension, key, want string, absentOK bool) bool {
	found := false
	for i := 0; i < x.n; i++ {
		if string(x.pairs[i].Key) != key {
			continue
		}
		found = true
		if bytes.EqualFold(x.pairs[i].Value, []byte(want)) {
			return true
		}
	}
	return !found && absentOK
}

const (
	verOK = iota
	verUnsupported
	verMalformed
)

// supportedVersion accepts "9.<digits>[.<digits>...]" and the same for 10.
func supportedVersion(v []byte) int {
	if len(v) == 0 || len(v) > 32 {
		return verMalformed
	}
	for i, c := range v {
		switch {
		case c >= '0' && c <= '9':
		case c == '.' && i > 0 && v[i-1] != '.' && i < len(v)-1:
		default:
			return verMalformed
		}
	}
	if bytes.HasPrefix(v, []byte("9.")) || bytes.HasPrefix(v, []byte("10.")) {
		return verOK
	}
	return verUnsupported
}

// validSig: 1..32 of [A-Za-z0-9_.-].
func validSig(s []byte) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// validSeverity: 0..10, or Unknown/Low/Medium/High/Very-High (CEF spec).
func validSeverity(s []byte) bool {
	switch len(s) {
	case 1:
		return s[0] >= '0' && s[0] <= '9'
	case 2:
		return s[0] == '1' && s[1] == '0'
	}
	for _, w := range [...]string{"Unknown", "Low", "Medium", "High", "Very-High"} {
		if bytes.EqualFold(s, []byte(w)) {
			return true
		}
	}
	return false
}

// attrText decodes and sanitizes a value for an Attr.
func attrText(v []byte) string {
	if len(v) <= event.MaxAttrValLen && plainASCII(v) {
		return string(v) // fast path: nothing to decode or sanitize
	}
	if len(v) > 4*event.MaxAttrValLen {
		v = v[:4*event.MaxAttrValLen] // bound work; SanitizeAttr truncates further
	}
	return event.SanitizeAttr(Unescape(v))
}

// plainASCII reports printable ASCII without escapes.
func plainASCII(v []byte) bool {
	for _, c := range v {
		if c < 0x20 || c > 0x7e || c == '\\' {
			return false
		}
	}
	return true
}

func firstRaw(x *Extension, keys []string) ([]byte, bool) {
	for _, k := range keys {
		if v, ok := x.Get(k); ok && len(v) > 0 {
			return v, true
		}
	}
	return nil, false
}

// firstText returns the first present key's value as subject text. A value
// longer than event.MaxTextLen once decoded is refused (ok=false), not
// truncated, so two long names never collapse into one subject.
func firstText(x *Extension, keys []string) (string, bool) {
	v, ok := firstRaw(x, keys)
	if !ok {
		return "", false
	}
	if len(v) > 2*event.MaxTextLen {
		return "", false
	}
	if len(v) <= event.MaxTextLen && plainASCII(v) && v[0] != ' ' && v[len(v)-1] != ' ' {
		return string(v), true // fast path, identical to the slow path's result
	}
	s := Unescape(v)
	if len(s) > event.MaxTextLen {
		return "", false
	}
	return event.SanitizeText(strings.TrimSpace(s)), true
}

const (
	userOK = iota
	userMissing
	userTruncated
)

// lenientText is firstText for failure lines: a missing or empty name gives
// "" and userMissing, a name longer than event.MaxTextLen once decoded is
// cut on a rune boundary (userTruncated). The result is always sanitized.
func lenientText(x *Extension, keys []string) (string, int) {
	v, ok := firstRaw(x, keys)
	if !ok {
		return "", userMissing
	}
	cut := false
	if len(v) > 4*event.MaxTextLen {
		v, cut = v[:4*event.MaxTextLen], true // bound work before decoding
	}
	s := strings.TrimSpace(Unescape(v))
	if len(s) > event.MaxTextLen {
		cut = true
	}
	s = event.SanitizeText(s)
	switch {
	case s == "":
		return "", userMissing
	case cut:
		return s, userTruncated
	}
	return s, userOK
}

// firstAddr returns the first present address key. Absent is fine (zero
// Addr, ok=true); present but invalid is not.
func firstAddr(x *Extension, keys []string) (netip.Addr, bool) {
	for _, k := range keys {
		if v, ok := x.Get(k); ok {
			return parseAddr(v)
		}
	}
	return netip.Addr{}, true
}

func optAddr(x *Extension, key string) (netip.Addr, bool) {
	v, ok := x.Get(key)
	if !ok {
		return netip.Addr{}, true
	}
	return parseAddr(v)
}

func parseAddr(v []byte) (netip.Addr, bool) {
	if len(v) < 2 || len(v) > 45 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(string(v))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func optPort(x *Extension, key string) (uint16, bool) {
	v, ok := x.Get(key)
	if !ok {
		return 0, true
	}
	if len(v) == 0 || len(v) > 5 {
		return 0, false
	}
	var n uint32
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + uint32(c-'0')
	}
	if n > 0xffff {
		return 0, false
	}
	return uint16(n), true
}

// optProto maps proto to tcp/udp/icmp/icmpv6 (by name or number) or a
// bounded lower-case token.
func optProto(x *Extension) (string, bool) {
	v, ok := x.Get(keyProto)
	if !ok {
		return "", true
	}
	switch {
	case bytes.EqualFold(v, []byte("tcp")) || string(v) == "6":
		return "tcp", true
	case bytes.EqualFold(v, []byte("udp")) || string(v) == "17":
		return "udp", true
	case bytes.EqualFold(v, []byte("icmp")) || string(v) == "1":
		return "icmp", true
	case bytes.EqualFold(v, []byte("icmpv6")) || bytes.EqualFold(v, []byte("ipv6-icmp")) || string(v) == "58":
		return "icmpv6", true
	}
	if len(v) == 0 || len(v) > 16 {
		return "", false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", false
		}
	}
	return strings.ToLower(string(v)), true
}

// firewallAction reads the action from the extension, falling back to the
// signature name. ok=false means it cannot be determined without guessing.
// IDS-style "alert"/"detected" map to pass (traffic was not stopped).
//
// The name fallback matches whole words only ("Unblocked" is not "block"),
// and a name with both block and allow words, or a negation ("not"), is
// undeterminable.
func firewallAction(x *Extension, name []byte) (block, ok bool) {
	if v, found := firstRaw(x, actionKeys); found {
		return actionWord(v)
	}
	if wordExactAny(name, []string{"not", "no", "never"}) {
		return false, false
	}
	b := wordExactAny(name, []string{"block", "blocked", "blocking", "drop", "dropped", "deny", "denied", "reject", "rejected"})
	a := wordExactAny(name, []string{"allow", "allowed", "accept", "accepted", "pass", "passed"})
	switch {
	case b && !a:
		return true, true
	case a && !b:
		return false, true
	}
	return false, false
}
