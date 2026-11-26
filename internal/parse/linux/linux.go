// Package linux holds Security Goblin's parsers for Linux authentication and
// account logs: OpenSSH (linux.sshd), sudo/su/doas (linux.sudo) and
// shadow-utils account tools (linux.account).
//
// Every parser works on a parse.Record whose App/Body were split by intake.
// Records whose App is empty and whose Body still starts with a syslog tag
// ("sshd[123]: ...") are accepted too. The App name is checked first, so a
// record from an unknown program costs a few comparisons and returns
// parse.Unsupported.
//
// What is guaranteed: the parsers are stateless (safe for concurrent use),
// never panic, never echo input in errors (they return no errors at all), copy
// only bounded, sanitized substrings into events, and every parse.Parsed
// event passes event.Validate.
//
// What is NOT guaranteed:
//   - Truthfulness. Every field is what the log line claims. Host, App, user
//     names and addresses can be forged by anyone able to write to the log
//     stream; source identity comes from intake, not from here.
//   - Deduplication. Several programs log one action more than once (for
//     example sshd "Invalid user" followed by "Failed password for invalid
//     user", or passwd's PAM and shadow lines). Each recognised line becomes
//     its own event; rules must count with that in mind.
//   - Completeness. Formats outside the documented set are reported as
//     Unsupported (or, for sshd, Ignored), never guessed.
//   - Secrecy of command lines. linux.sudo stores the sanitized command line
//     (bounded to 256 bytes) as sudo logged it; a command that carries a
//     secret on its command line will carry it into the store.
package linux

import (
	"net/netip"
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// maxTag bounds the syslog tag accepted at the start of a bare body.
const maxTag = 64

// All returns one instance of every parser in this package, in the order a
// Linux source would normally list them.
func All() []parse.Parser { return []parse.Parser{SSHD{}, Sudo{}, Account{}} }

// program returns the program name of rec and its message text. The name is
// taken from rec.App when set (a trailing "[pid]" or ":" is tolerated) and
// otherwise from a "name[pid]: " or "name: " tag at the start of the body. A
// directory prefix ("/usr/sbin/sshd") is dropped. ok is false when no name
// can be found. The returned name aliases its input; callers only compare it.
func program(rec *parse.Record) (name string, body []byte, ok bool) {
	if rec.App != "" {
		name = trimTag(rec.App)
		body = rec.Body
		// Some senders repeat the tag inside the message; drop it when it
		// names the same program.
		if n, rest, tok := splitTag(body); tok && n == name {
			body = rest
		}
		return name, body, name != ""
	}
	name, body, ok = splitTag(rec.Body)
	return name, body, ok
}

// trimTag strips "[pid]", a trailing ':' and a directory prefix from a tag.
func trimTag(s string) string {
	s = strings.TrimSuffix(s, ":")
	if i := strings.IndexByte(s, '['); i >= 0 && strings.HasSuffix(s, "]") {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// splitTag parses "name[pid]: rest" or "name: rest" at the start of b.
func splitTag(b []byte) (string, []byte, bool) {
	n := 0
	for n < len(b) && n < maxTag && isTagByte(b[n]) {
		n++
	}
	if n == 0 || n == len(b) {
		return "", nil, false
	}
	end := n
	if b[end] == '[' {
		j := end + 1
		for j < len(b) && j-end <= 11 && b[j] >= '0' && b[j] <= '9' {
			j++
		}
		if j == end+1 || j >= len(b) || b[j] != ']' {
			return "", nil, false
		}
		end = j + 1
	}
	if end >= len(b) || b[end] != ':' {
		return "", nil, false
	}
	rest := b[end+1:]
	if len(rest) > 0 && rest[0] == ' ' {
		rest = rest[1:]
	}
	name := b[:n]
	if i := lastSlash(name); i >= 0 {
		name = name[i+1:]
	}
	if len(name) == 0 {
		return "", nil, false
	}
	return intern(name), rest, true
}

// intern maps a tag to the constant name of a program this package knows,
// without allocating. Unknown tags become "?", which matches no parser.
func intern(b []byte) string {
	switch string(b) {
	case "sshd":
		return "sshd"
	case "sshd-session":
		return "sshd-session"
	case "sshd-auth":
		return "sshd-auth"
	case "sudo":
		return "sudo"
	case "su":
		return "su"
	case "doas":
		return "doas"
	case "useradd":
		return "useradd"
	case "userdel":
		return "userdel"
	case "usermod":
		return "usermod"
	case "groupadd":
		return "groupadd"
	case "groupdel":
		return "groupdel"
	case "groupmod":
		return "groupmod"
	case "gpasswd":
		return "gpasswd"
	case "passwd":
		return "passwd"
	case "chpasswd":
		return "chpasswd"
	case "chage":
		return "chage"
	}
	return "?"
}

func lastSlash(b []byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == '/' {
			return i
		}
	}
	return -1
}

func isTagByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '/'
}

// clean returns s when it is printable ASCII within max bytes, and the
// sanitized form otherwise. The fast path does not allocate.
func clean(s string, max int) string {
	if len(s) <= max {
		i := 0
		for i < len(s) && s[i] >= 0x20 && s[i] < 0x7f {
			i++
		}
		if i == len(s) {
			return s
		}
	}
	if max == event.MaxTextLen {
		return event.SanitizeText(s)
	}
	return event.SanitizeAttr(s)
}

// name validates an account name: non-empty, at most MaxTextLen bytes. The
// result is sanitized.
func name(s string) (string, bool) {
	if s == "" || len(s) > event.MaxTextLen {
		return "", false
	}
	return clean(s, event.MaxTextLen), true
}

// token reports whether s is non-empty printable ASCII without spaces, at
// most max bytes. Used for values copied into attributes verbatim.
func token(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// digits reports whether s is 1..max ASCII digits.
func digits(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parsePort parses a decimal TCP/UDP port (0..65535).
func parsePort(s string) (uint16, bool) {
	if !digits(s, 5) {
		return 0, false
	}
	v := 0
	for i := 0; i < len(s); i++ {
		v = v*10 + int(s[i]-'0')
	}
	if v > 65535 {
		return 0, false
	}
	return uint16(v), true
}

// parseAddr parses an IPv4 or IPv6 address. IPv4-mapped IPv6 addresses are
// unmapped and zones dropped, so one host has one textual form.
func parseAddr(s string) (netip.Addr, bool) {
	if s == "" || len(s) > 64 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

// hostName reports whether s is a syntactically valid DNS host name (not an
// IP address): 1..253 bytes of dot-separated labels, each 1..63 bytes of
// [A-Za-z0-9_-] not starting or ending with '-', with at least one letter.
// It is only kept as text: a name is never treated as a remote address.
func hostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if _, ok := parseAddr(s); ok {
		return false
	}
	letter, label := false, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '.':
			if label == 0 || s[i-1] == '-' {
				return false
			}
			label = 0
			continue
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letter = true
		case c >= '0' && c <= '9' || c == '_':
		case c == '-':
			if label == 0 {
				return false
			}
		default:
			return false
		}
		if label++; label > 63 {
			return false
		}
	}
	return letter && label > 0 && s[len(s)-1] != '-'
}

// hostPort parses "HOST port N" where HOST passes hostName and returns the
// remainder after the port digits (refusing "22xyz" like addrPort).
func hostPort(s string) (host, rest string, ok bool) {
	i := strings.IndexByte(s, ' ')
	if i < 0 || !hostName(s[:i]) || !strings.HasPrefix(s[i+1:], "port ") {
		return "", "", false
	}
	host, s = s[:i], s[i+1+len("port "):]
	j := 0
	for j < len(s) && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	if _, ok := parsePort(s[:j]); !ok || (j < len(s) && s[j] != ' ' && s[j] != ':') {
		return "", "", false
	}
	return host, s[j:], true
}

// addrPort parses "ADDR port N" followed by an optional remainder that starts
// with a space or ':'. It returns the remainder. Anything else after the
// port digits ("22xyz") is refused.
func addrPort(s string) (netip.Addr, uint16, string, bool) {
	i := strings.IndexByte(s, ' ')
	if i < 0 {
		return netip.Addr{}, 0, "", false
	}
	a, ok := parseAddr(s[:i])
	if !ok {
		return netip.Addr{}, 0, "", false
	}
	s = s[i+1:]
	if !strings.HasPrefix(s, "port ") {
		return netip.Addr{}, 0, "", false
	}
	s = s[5:]
	j := 0
	for j < len(s) && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	p, ok := parsePort(s[:j])
	if !ok || (j < len(s) && s[j] != ' ' && s[j] != ':') {
		return netip.Addr{}, 0, "", false
	}
	return a, p, s[j:], true
}

// pamField returns the value of key ("rhost=") in a PAM key=value list. The
// value runs to the next space. The "user=" field is last in pam_unix lines
// and may contain spaces, so last=true takes the rest of the line instead.
func pamField(s, key string, last bool) (string, bool) {
	i := 0
	for {
		j := strings.Index(s[i:], key)
		if j < 0 {
			return "", false
		}
		j += i
		if j == 0 || s[j-1] == ' ' || s[j-1] == ';' {
			v := s[j+len(key):]
			if last {
				return strings.TrimRight(v, " "), true
			}
			if k := strings.IndexByte(v, ' '); k >= 0 {
				v = v[:k]
			}
			return v, true
		}
		i = j + len(key)
	}
}

// pamService parses "pam_MODULE(SERVICE:TYPE): rest" and returns service,
// type and rest.
func pamService(s string) (svc, typ, rest string, ok bool) {
	if !strings.HasPrefix(s, "pam_") {
		return "", "", "", false
	}
	o := strings.IndexByte(s, '(')
	c := strings.Index(s, "): ")
	if o < 0 || c < o || c-o > 64 {
		return "", "", "", false
	}
	inner := s[o+1 : c]
	k := strings.IndexByte(inner, ':')
	if k < 0 {
		return "", "", "", false
	}
	return inner[:k], inner[k+1:], s[c+3:], true
}

// stripUID splits "name(uid=N)" into name and N. Without the suffix uid is "".
func stripUID(s string) (n, uid string) {
	if strings.HasSuffix(s, ")") {
		if i := strings.LastIndex(s, "(uid="); i >= 0 {
			u := s[i+5 : len(s)-1]
			if digits(u, 10) {
				return s[:i], u
			}
		}
	}
	return s, ""
}

// attrs is a small builder that never exceeds event.MaxAttrs. It allocates
// on the first add, so lines that end up Ignored cost nothing here.
type attrs struct{ a []event.Attr }

func newAttrs() attrs { return attrs{} }

// add appends key=value, sanitizing value; it drops attributes beyond the
// limit and empty values.
func (b *attrs) add(k, v string) {
	if v == "" || len(b.a) >= event.MaxAttrs {
		return
	}
	if b.a == nil {
		b.a = make([]event.Attr, 0, event.MaxAttrs)
	}
	b.a = append(b.a, event.Attr{Key: k, Value: clean(v, event.MaxAttrValLen)})
}

func (b *attrs) list() []event.Attr {
	if len(b.a) == 0 {
		return nil
	}
	return b.a
}

// finish copies the parsed fields of e onto parse.Base (hashing the raw line
// only for lines that become events), validates the result and turns a
// validation failure into Malformed, so a Parsed result always carries a
// valid event.
func finish(p parse.Parser, rec *parse.Record, e *event.Event) (event.Event, parse.Result) {
	out := parse.Base(p, rec)
	out.Kind, out.Outcome, out.App, out.Subject = e.Kind, e.Outcome, e.App, e.Subject
	out.RemoteAddr, out.RemotePort, out.Attrs = e.RemoteAddr, e.RemotePort, e.Attrs
	if out.Validate() != nil {
		return event.Event{}, parse.Malformed
	}
	return out, parse.Parsed
}
