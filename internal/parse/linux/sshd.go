package linux

import (
	"net/netip"
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// SSHD parses OpenSSH 8.x-10.x server messages (programs sshd, sshd-session
// and sshd-auth).
//
// Mapping:
//   - "Failed METHOD for [invalid user ]USER from ADDR port N ssh2",
//     "Invalid user USER from ADDR [port N]", PAM "authentication failure"
//     for service sshd, and "maximum authentication attempts exceeded" become
//     auth.attempt/failure with Attrs method and reason (invalid_user,
//     bad_password, bad_key, failed, max_attempts).
//   - "Accepted METHOD for USER from ADDR port N ssh2[: TYPE FP]" becomes
//     auth.attempt/success with method, and key_type/key_fp when logged.
//   - "Disconnected from ...", "Connection closed by ..." and "Connection
//     reset by ..." become session.end with user_state and stage.
//   - Every other sshd message (including "Received disconnect", which is
//     always followed by a "Disconnected from" line, and PAM session lines) is
//     Ignored.
//
// User names on failure lines are attacker-chosen. An empty name is kept as
// an empty Subject and an oversize name is truncated with Attr
// user_truncated=true, so that odd names cannot hide a brute-force attempt
// behind a Malformed count. On success and session lines an empty or
// oversize name is Malformed.
//
// Host names (sshd with UseDNS=yes): reverse DNS is controlled by whoever
// owns the client's address, so a name is never used as RemoteAddr. On
// failure lines (Failed, Invalid user, max attempts, PAM) a syntactically
// valid host name where the address belongs is kept as attr remote_host
// with no RemoteAddr, and only when the line has no IP candidate at all
// (an IP in the fixed grammar always wins). A PAM rhost that is neither an
// IP nor a host name gives attr rhost=unparsed. Failure lines with a host
// name and key info after "ssh2: ", and every success or session line with
// a host name, are Malformed.
//
// Addresses are anchored to OpenSSH's fixed grammar (see userFrom), not to
// the first or last " from ": a user name or certificate key ID that
// contains " from ADDR port N ssh2" cannot move RemoteAddr. When both are
// attacker-controlled and the line is genuinely ambiguous, the event is kept
// without an address and with Attrs ambiguous=true and addr_candidates.
// Text after the port that is not " ssh2[: INFO]" makes the line Malformed.
//
// Not guaranteed: correlation between the lines of one connection, and
// dedup of the "Invalid user" line against the "Failed ... invalid user" line
// that usually follows it.
type SSHD struct{}

func (SSHD) Name() string { return "linux.sshd" }

// Version 3: host-name failure lines are kept (remote_host) instead of
// Malformed.
func (SSHD) Version() uint16 { return 3 }

func sshdApp(n string) (string, bool) {
	switch n {
	case "sshd":
		return "sshd", true
	case "sshd-session":
		return "sshd-session", true
	case "sshd-auth":
		return "sshd-auth", true
	}
	return "", false
}

func (p SSHD) Parse(rec *parse.Record) (event.Event, parse.Result) {
	if rec == nil {
		return event.Event{}, parse.Unsupported
	}
	n, body, ok := program(rec)
	if !ok {
		return event.Event{}, parse.Unsupported
	}
	app, ok := sshdApp(n)
	if !ok {
		return event.Event{}, parse.Unsupported
	}
	msg := string(body)
	msg, repeat := unwrapRepeat(msg)
	msg = strings.TrimPrefix(msg, "error: ")
	preauth := false
	if t, ok := strings.CutSuffix(msg, " [preauth]"); ok {
		msg, preauth = t, true
	}

	var e event.Event // base fields are filled by finish, only for Parsed lines
	e.App = app
	b := newAttrs()
	var res parse.Result
	switch {
	case strings.HasPrefix(msg, "Failed "):
		res = sshFailed(&e, &b, msg[len("Failed "):])
	case strings.HasPrefix(msg, "Accepted "):
		res = sshAccepted(&e, &b, msg[len("Accepted "):])
	case strings.HasPrefix(msg, "Invalid user "):
		res = sshInvalid(&e, &b, msg[len("Invalid user "):])
	case strings.HasPrefix(msg, "maximum authentication attempts exceeded for "):
		res = sshMaxAttempts(&e, &b, msg[len("maximum authentication attempts exceeded for "):])
	case strings.HasPrefix(msg, "Disconnected from "):
		res = sshClosed(&e, &b, msg[len("Disconnected from "):])
	case strings.HasPrefix(msg, "Connection closed by "):
		res = sshClosed(&e, &b, msg[len("Connection closed by "):])
	case strings.HasPrefix(msg, "Connection reset by "):
		res = sshClosed(&e, &b, msg[len("Connection reset by "):])
	case strings.HasPrefix(msg, "pam_"):
		res = sshPAM(&e, &b, msg)
	default:
		return event.Event{}, parse.Ignored
	}
	if res != parse.Parsed {
		return event.Event{}, res
	}
	if preauth {
		b.add("stage", "preauth")
	}
	if repeat != "" {
		b.add("repeat", repeat)
	}
	e.Attrs = b.list()
	return finish(p, rec, &e)
}

// methodName maps an OpenSSH auth method to a fixed attribute value.
func methodName(m string) string {
	switch m {
	case "password":
		return "password"
	case "publickey":
		return "publickey"
	case "keyboard-interactive/pam":
		return "keyboard-interactive/pam"
	case "keyboard-interactive":
		return "keyboard-interactive"
	case "hostbased":
		return "hostbased"
	case "gssapi-with-mic":
		return "gssapi-with-mic"
	case "none":
		return "none"
	}
	return "other"
}

func failReason(method string) string {
	switch method {
	case "password", "keyboard-interactive/pam", "keyboard-interactive":
		return "bad_password"
	case "publickey":
		return "bad_key"
	}
	return "failed"
}

// failUser applies the lenient failure-line rules for user names.
func failUser(e *event.Event, b *attrs, u string) {
	if len(u) > event.MaxTextLen {
		b.add("user_truncated", "true")
	}
	e.Subject = clean(u, event.MaxTextLen)
}

// splitInvalid removes an "invalid user " prefix.
func splitInvalid(user string) (string, bool) {
	if u, ok := strings.CutPrefix(user, "invalid user "); ok {
		return u, true
	}
	if user == "invalid user" { // empty invalid user name
		return "", true
	}
	return user, false
}

// maxCandidates bounds the " from " positions examined on one line.
const maxCandidates = 16

// fromAddr is one " from ADDR port N ssh2[...]" position that fits the
// OpenSSH grammar.
type fromAddr struct {
	at     int // index of " from " in the line
	addr   netip.Addr
	port   uint16
	info   string // text after "ssh2: ", "" when none
	strong bool   // ends the line or is followed by well-formed key info
}

// userFrom splits "[invalid user ]USER from ADDR port N[ ssh2[: INFO]]",
// the fixed grammar OpenSSH uses for Failed/Accepted/max-attempts lines.
//
// Both USER (any name a client sends) and INFO (a certificate key ID chosen
// by whoever made the certificate) can contain text that looks like
// " from ADDR port N ssh2", so neither the first nor the last " from " can
// be trusted. Every " from " whose right side fits the grammar is a
// candidate; a candidate is strong when the line ends there or INFO is
// well-formed key info (keyInfoStrict), which an injected candidate inside
// USER cannot be unless the attacker also controls INFO. Exactly one strong
// candidate (or, without strong ones, exactly one weak one) is used. More
// than one means the line is ambiguous: the caller keeps the event without
// an address and records the candidates. ok=false means no candidate.
func userFrom(s string) (user string, cand fromAddr, invalid, ambiguous bool, all []fromAddr, ok bool) {
	var buf [maxCandidates]fromAddr
	n := 0
	for i := 0; i < len(s) && n < len(buf); {
		j := strings.Index(s[i:], " from ")
		if j < 0 {
			break
		}
		j += i
		if c, ok := fromTail(s[j+len(" from "):]); ok {
			c.at = j
			buf[n] = c
			n++
		}
		i = j + 1
	}
	all = buf[:n]
	pick := -1
	for _, strong := range [...]bool{true, false} {
		cnt := 0
		for k := range all {
			if all[k].strong == strong {
				cnt++
				pick = k
			}
		}
		if cnt == 1 {
			break
		}
		if cnt > 1 {
			ambiguous, pick = true, 0
			break
		}
		pick = -1
	}
	if pick < 0 {
		return "", fromAddr{}, false, false, nil, false
	}
	cand = all[pick]
	user, invalid = splitInvalid(s[:cand.at])
	return user, cand, invalid, ambiguous, all, true
}

// fromTail parses "ADDR port N" optionally followed by " ssh2" and then
// ": INFO". Nothing else may follow.
func fromTail(t string) (fromAddr, bool) {
	a, port, rest, ok := addrPort(t)
	if !ok {
		return fromAddr{}, false
	}
	c := fromAddr{addr: a, port: port}
	switch {
	case rest == "", rest == " ssh2":
		c.strong = true
	case strings.HasPrefix(rest, " ssh2: "):
		c.info = rest[len(" ssh2: "):]
		c.strong = keyInfoStrict(c.info)
	default:
		return fromAddr{}, false
	}
	return c, true
}

// keyInfoStrict reports whether info is exactly OpenSSH key info:
// "TYPE FP" or "TYPE FP ID KEYID (serial N) CA TYPE FP".
func keyInfoStrict(info string) bool {
	_, _, rest, ok := keyTypeFP(info)
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	r, ok := strings.CutPrefix(rest, " ID ")
	if !ok {
		return false
	}
	k := strings.LastIndex(r, " (serial ")
	if k < 0 {
		return false
	}
	r = r[k+len(" (serial "):]
	e := strings.Index(r, ") CA ")
	if e < 0 || !digits(r[:e], 20) {
		return false
	}
	_, _, rest, ok = keyTypeFP(r[e+len(") CA "):])
	return ok && rest == ""
}

// keyTypeFP parses "TYPE FP" at the start of s and returns the rest.
func keyTypeFP(s string) (typ, fp, rest string, ok bool) {
	i := strings.IndexByte(s, ' ')
	if i < 0 {
		return "", "", "", false
	}
	typ, fp = s[:i], s[i+1:]
	if j := strings.IndexByte(fp, ' '); j >= 0 {
		fp, rest = fp[:j], fp[j:]
	}
	if !keyType(typ) || !fingerprint(fp) {
		return "", "", "", false
	}
	return typ, fp, rest, true
}

func keyType(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '@' || c == '.') {
			return false
		}
	}
	return true
}

// fingerprint accepts "SHA256:base64" and "MD5:hex:hex...".
func fingerprint(s string) bool {
	h, v, ok := strings.Cut(s, ":")
	if !ok || (h != "SHA256" && h != "MD5") || v == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' || c == ':') {
			return false
		}
	}
	return true
}

// keyInfo records key_type and key_fp from well-formed key info.
func keyInfo(b *attrs, info string) {
	if !keyInfoStrict(info) {
		return
	}
	typ, fp, _, _ := keyTypeFP(info)
	b.add("key_type", typ)
	b.add("key_fp", fp)
}

// hostFrom is the UseDNS fallback for failure lines that have no IP
// candidate: "[invalid user ]USER from HOST port N[ ssh2]" with nothing
// after. The last " from " is used, since nothing may follow the tail and
// text injected into USER always lies to its left.
func hostFrom(s string) (user, host string, invalid, ok bool) {
	i := strings.LastIndex(s, " from ")
	if i < 0 {
		return "", "", false, false
	}
	h, rest, ok := hostPort(s[i+len(" from "):])
	if !ok || (rest != "" && rest != " ssh2") {
		return "", "", false, false
	}
	user, invalid = splitInvalid(s[:i])
	return user, h, invalid, true
}

// setFrom stores the chosen address, or for an ambiguous line no address
// and the candidates (Attrs ambiguous, addr_candidates), so an injected
// address can never be credited to an innocent host.
func setFrom(e *event.Event, b *attrs, c fromAddr, ambiguous bool, all []fromAddr) {
	if !ambiguous {
		e.RemoteAddr, e.RemotePort = c.addr, c.port
		return
	}
	b.add("ambiguous", "true")
	var sb strings.Builder
	for k, x := range all {
		if k == 4 {
			break
		}
		if k > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(netip.AddrPortFrom(x.addr, x.port).String())
	}
	b.add("addr_candidates", sb.String())
}

func sshFailed(e *event.Event, b *attrs, s string) parse.Result {
	sp := strings.Index(s, " for ")
	if sp <= 0 {
		return parse.Ignored
	}
	method := methodName(s[:sp])
	user, c, invalid, amb, all, ok := userFrom(s[sp+len(" for "):])
	host := ""
	if !ok {
		if user, host, invalid, ok = hostFrom(s[sp+len(" for "):]); !ok {
			return parse.Malformed
		}
	}
	e.Kind, e.Outcome = event.AuthAttempt, event.OutcomeFailure
	failUser(e, b, user)
	b.add("method", method)
	if host != "" {
		if invalid {
			b.add("reason", "invalid_user")
		} else {
			b.add("reason", failReason(method))
		}
		b.add("remote_host", clean(host, event.MaxAttrValLen))
		return parse.Parsed
	}
	if invalid {
		b.add("reason", "invalid_user")
	} else {
		b.add("reason", failReason(method))
	}
	setFrom(e, b, c, amb, all)
	if !amb {
		keyInfo(b, c.info)
	}
	return parse.Parsed
}

func sshAccepted(e *event.Event, b *attrs, s string) parse.Result {
	sp := strings.Index(s, " for ")
	if sp <= 0 {
		return parse.Ignored
	}
	method := methodName(s[:sp])
	user, c, invalid, amb, all, ok := userFrom(s[sp+len(" for "):])
	if !ok || invalid {
		return parse.Malformed
	}
	u, ok := name(user)
	if !ok {
		return parse.Malformed
	}
	e.Kind, e.Outcome = event.AuthAttempt, event.OutcomeSuccess
	e.Subject = u
	b.add("method", method)
	setFrom(e, b, c, amb, all)
	if !amb {
		keyInfo(b, c.info)
	}
	return parse.Parsed
}

// sshInvalid parses "USER from ADDR[ port N]". Nothing follows the address
// in OpenSSH's format, so the last " from " is the real one: text injected
// into USER always lies to its left.
func sshInvalid(e *event.Event, b *attrs, s string) parse.Result {
	i := strings.LastIndex(s, " from ")
	var user, tail string
	switch {
	case i >= 0:
		user, tail = s[:i], s[i+len(" from "):]
	case strings.HasPrefix(s, "from "): // empty user: "Invalid user  from ..."
		tail = s[len("from "):]
	default:
		return parse.Malformed
	}
	e.Kind, e.Outcome = event.AuthAttempt, event.OutcomeFailure
	if a, port, rest, ok := addrPort(tail); ok && rest == "" {
		e.RemoteAddr, e.RemotePort = a, port
	} else if a, ok := parseAddr(tail); ok { // older form without port
		e.RemoteAddr = a
	} else if h, rest, ok := hostPort(tail); ok && rest == "" { // UseDNS
		b.add("remote_host", clean(h, event.MaxAttrValLen))
	} else if hostName(tail) {
		b.add("remote_host", clean(tail, event.MaxAttrValLen))
	} else {
		return parse.Malformed
	}
	failUser(e, b, user)
	b.add("reason", "invalid_user")
	return parse.Parsed
}

func sshMaxAttempts(e *event.Event, b *attrs, s string) parse.Result {
	user, c, invalid, amb, all, ok := userFrom(s)
	host := ""
	if !ok {
		if user, host, invalid, ok = hostFrom(s); !ok {
			return parse.Malformed
		}
	}
	e.Kind, e.Outcome = event.AuthAttempt, event.OutcomeFailure
	failUser(e, b, user)
	b.add("reason", "max_attempts")
	if invalid {
		b.add("user_state", "invalid")
	}
	if host != "" {
		b.add("remote_host", clean(host, event.MaxAttrValLen))
		return parse.Parsed
	}
	setFrom(e, b, c, amb, all)
	return parse.Parsed
}

// sshClosed parses "[user|authenticating user|invalid user USER ]ADDR port N".
func sshClosed(e *event.Event, b *attrs, s string) parse.Result {
	pi := strings.LastIndex(s, " port ")
	if pi < 0 {
		return parse.Malformed
	}
	port, ok := parsePort(s[pi+len(" port "):])
	if !ok {
		return parse.Malformed
	}
	head := s[:pi]
	ai := strings.LastIndexByte(head, ' ')
	addrS, who := head, ""
	if ai >= 0 {
		addrS, who = head[ai+1:], head[:ai]
	}
	a, ok := parseAddr(addrS)
	if !ok {
		return parse.Malformed
	}
	e.Kind = event.SessionEnd
	e.RemoteAddr, e.RemotePort = a, port
	if ai < 0 {
		return parse.Parsed
	}
	var user, state string
	switch {
	case strings.HasPrefix(who, "authenticating user "):
		user, state = who[len("authenticating user "):], "authenticating"
	case strings.HasPrefix(who, "invalid user "):
		user, state = who[len("invalid user "):], "invalid"
	case who == "invalid user":
		state = "invalid"
	case strings.HasPrefix(who, "user "):
		user, state = who[len("user "):], "authenticated"
	default:
		return parse.Malformed
	}
	if state == "invalid" {
		failUser(e, b, user)
	} else {
		u, ok := name(user)
		if !ok {
			return parse.Malformed
		}
		e.Subject = u
	}
	b.add("user_state", state)
	return parse.Parsed
}

// sshPAM handles PAM authentication failures for service sshd; other PAM
// lines (sessions, "check pass", summaries) are Ignored.
func sshPAM(e *event.Event, b *attrs, s string) parse.Result {
	svc, typ, rest, ok := pamService(s)
	if !ok || svc != "sshd" || typ != "auth" || !strings.HasPrefix(rest, "authentication failure;") {
		return parse.Ignored
	}
	e.Kind, e.Outcome = event.AuthAttempt, event.OutcomeFailure
	if h, ok := pamField(rest, "rhost=", false); ok && h != "" {
		// A host name (UseDNS) is kept as text, never as an address; a
		// value that is neither is noted, not refused, so it cannot hide
		// the failure.
		switch a, ok := parseAddr(h); {
		case ok:
			e.RemoteAddr = a
		case hostName(h):
			b.add("remote_host", clean(h, event.MaxAttrValLen))
		default:
			b.add("rhost", "unparsed")
		}
	}
	b.add("method", "password")
	if u, ok := pamField(rest, "user=", true); ok && u != "" {
		failUser(e, b, u)
		b.add("reason", "bad_password")
	} else {
		b.add("reason", "invalid_user")
	}
	return parse.Parsed
}

// unwrapRepeat removes rsyslog's "message repeated N times: [ MSG]" wrapper
// and returns MSG and N. Without the wrapper count is "".
func unwrapRepeat(s string) (msg, count string) { return parse.UnwrapRepeat(s) }
