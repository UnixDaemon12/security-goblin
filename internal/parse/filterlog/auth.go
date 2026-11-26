package filterlog

import (
	"net/netip"
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// AuthName and AuthVersion identify the web GUI sign-in parser.
const (
	AuthName = "pfsense.auth"
	// Version 3: the unquoted OPNsense failure form never sets RemoteAddr
	// (ambiguous, addr_candidates).
	AuthVersion uint16 = 3
	// maxAuthBody bounds the sign-in message body.
	maxAuthBody = 2048
)

// AuthParser maps pfSense and OPNsense web GUI sign-in lines to
// event.AuthAttempt. It holds no state and is safe for concurrent use.
//
// Recognised (app -> message):
//
//	php-fpm, php, php-cgi:
//	  [/<script>.php: ]webConfigurator authentication error for user '<u>' from: <ip>
//	  [/<script>.php: ]Successful login for user '<u>' from: <ip>[ (<backend>)]
//	audit (OPNsense; UNCERTAIN wording, from memory):
//	  user <u> authenticated successfully[ for <service>]...
//	  user <u> could not authenticate[ for <service>]...
//	  authentication failed for user ['<u>'|<u>][ from[:] <ip>]...
//
// The user name is attacker-controlled on failures. The address is therefore
// taken from the LAST " from: " (pfSense appends the real one at the end),
// and the OPNsense outcome from the LAST outcome phrase, so a crafted name
// cannot spoof either. The unquoted form "authentication failed for user
// <u> from <ip>" has no delimiter after the name, and the address is
// optional, so a name such as "admin from 198.51.100.7" cannot be told from
// a real address: there the address is never RemoteAddr. The failure is
// kept with Attr ambiguous=true and, when exactly one valid address is
// claimed, addr_candidates=<ip>. On success lines a name that is empty, longer than
// event.MaxTextLen or padded with spaces is Malformed. On failure lines it is
// kept (sanitized, cut to event.MaxTextLen, Attr user_truncated or
// user_invalid) so that odd names cannot hide a failure. sshd and any other
// app are Unsupported (another lane).
//
// Not guaranteed: that the GUI really authenticated anyone (a success line
// is the firewall's claim), or that an OPNsense build uses these phrases.
type AuthParser struct{}

// NewAuth returns the "pfsense.auth" parser.
func NewAuth() AuthParser { return AuthParser{} }

func (AuthParser) Name() string    { return AuthName }
func (AuthParser) Version() uint16 { return AuthVersion }

func (p AuthParser) Parse(rec *parse.Record) (event.Event, parse.Result) {
	if rec == nil {
		return event.Event{}, parse.Unsupported
	}
	var (
		outcome event.Outcome
		user    string
		remote  netip.Addr
		service string
		cand    string
		amb     bool
		res     parse.Result
	)
	switch rec.App {
	case "php-fpm", "php", "php-cgi":
		outcome, user, remote, res = parsePHPAuth(rec.Body)
		service = "webgui"
	case "audit":
		var a auditResult
		a, res = parseAuditAuth(rec.Body)
		outcome, user, remote, service, amb, cand = a.outcome, a.user, a.remote, a.service, a.ambiguous, a.candidate
	default:
		return event.Event{}, parse.Unsupported
	}
	if res != parse.Parsed {
		return event.Event{}, res
	}
	e := parse.Base(p, rec)
	e.Kind = event.AuthAttempt
	e.Outcome = outcome
	e.RemoteAddr = remote
	if amb {
		e.Attrs = append(e.Attrs, event.Attr{Key: "ambiguous", Value: "true"})
		if cand != "" {
			e.Attrs = append(e.Attrs, event.Attr{Key: "addr_candidates", Value: cand})
		}
	}
	if service != "" {
		e.Attrs = append(e.Attrs, event.Attr{Key: "service", Value: service})
	}
	if outcome == event.OutcomeSuccess {
		if !validUser(user) {
			return event.Event{}, parse.Malformed
		}
		e.Subject = event.SanitizeText(user)
	} else {
		// Failure names are attacker-chosen: keep the event with a
		// sanitized, truncated subject and flag what was odd about it.
		var cut bool
		e.Subject, cut = parse.FailureSubject(user)
		switch {
		case cut:
			e.Attrs = append(e.Attrs, event.Attr{Key: "user_truncated", Value: "true"})
		case !validUser(user):
			e.Attrs = append(e.Attrs, event.Attr{Key: "user_invalid", Value: "true"})
		}
	}
	if e.Validate() != nil || (outcome == event.OutcomeSuccess && e.Subject == "") {
		return event.Event{}, parse.Malformed
	}
	return e, parse.Parsed
}

// stripScript removes a leading "/path/script.php: " prefix if present.
func stripScript(s string) string {
	if len(s) == 0 || s[0] != '/' {
		return s
	}
	i := strings.Index(s, ".php: ")
	if i < 0 || i > 128 || !token(s[1:i], 0, 128, "/_-.") {
		return s
	}
	return s[i+len(".php: "):]
}

func authBody(b []byte) (string, bool) {
	if len(b) == 0 || len(b) > maxAuthBody {
		return "", false
	}
	return strings.TrimRight(string(b), "\r\n"), true
}

func parsePHPAuth(b []byte) (event.Outcome, string, netip.Addr, parse.Result) {
	s, ok := authBody(b)
	if !ok {
		return 0, "", netip.Addr{}, parse.Unsupported
	}
	s = stripScript(s)
	const (
		failPrefix = "webConfigurator authentication error for user '"
		okPrefix   = "Successful login for user '"
		sep        = "' from: "
	)
	var outcome event.Outcome
	switch {
	case strings.HasPrefix(s, failPrefix):
		outcome, s = event.OutcomeFailure, s[len(failPrefix):]
	case strings.HasPrefix(s, okPrefix):
		outcome, s = event.OutcomeSuccess, s[len(okPrefix):]
	default:
		return 0, "", netip.Addr{}, parse.Unsupported
	}
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return 0, "", netip.Addr{}, parse.Malformed
	}
	user, rest := s[:i], s[i+len(sep):]
	if outcome == event.OutcomeSuccess {
		// Optional " (<backend>)" after the address, e.g. "(Local Database)".
		if j := strings.IndexByte(rest, ' '); j >= 0 {
			tail := rest[j+1:]
			if len(tail) < 2 || tail[0] != '(' || tail[len(tail)-1] != ')' || len(tail) > 66 ||
				strings.ContainsAny(tail[1:len(tail)-1], "()") {
				return 0, "", netip.Addr{}, parse.Malformed
			}
			rest = rest[:j]
		}
	}
	a, ok := anyFamily(rest)
	if !ok {
		return 0, "", netip.Addr{}, parse.Malformed
	}
	return outcome, user, a, parse.Parsed
}

// auditResult is what parseAuditAuth found. ambiguous: the address could
// have been written by the user (see AuthParser); candidate is the one
// claimed address then, if valid.
type auditResult struct {
	outcome   event.Outcome
	user      string
	remote    netip.Addr
	service   string
	ambiguous bool
	candidate string
}

func parseAuditAuth(b []byte) (auditResult, parse.Result) {
	s, ok := authBody(b)
	if !ok {
		return auditResult{}, parse.Unsupported
	}
	s = stripScript(s)
	var (
		outcome  event.Outcome
		user     string
		rest     string
		unquoted bool
	)
	switch {
	case strings.HasPrefix(s, "user "):
		body := s[len("user "):]
		const okP, failP = " authenticated successfully", " could not authenticate"
		io, ifl := strings.LastIndex(body, okP), strings.LastIndex(body, failP)
		switch {
		case io < 0 && ifl < 0:
			return auditResult{}, parse.Unsupported
		case io > ifl:
			outcome, user, rest = event.OutcomeSuccess, body[:io], body[io+len(okP):]
		default:
			outcome, user, rest = event.OutcomeFailure, body[:ifl], body[ifl+len(failP):]
		}
	case strings.HasPrefix(s, "authentication failed for user "):
		body := s[len("authentication failed for user "):]
		outcome = event.OutcomeFailure
		if strings.HasPrefix(body, "'") {
			j := strings.LastIndex(body, "'")
			if j <= 0 {
				return auditResult{}, parse.Malformed
			}
			user, rest = body[1:j], body[j+1:]
		} else {
			j := strings.IndexByte(body, ' ')
			if j < 0 {
				j = len(body)
			}
			user, rest, unquoted = body[:j], body[j:], true
		}
	default:
		return auditResult{}, parse.Unsupported
	}
	out := auditResult{outcome: outcome, user: user}
	if i := strings.LastIndex(rest, " from"); i >= 0 {
		r := strings.TrimPrefix(rest[i+len(" from"):], ":")
		r = strings.TrimPrefix(r, " ")
		if j := strings.IndexAny(r, " ,;[]()"); j >= 0 {
			r = r[:j]
		}
		a, ok := anyFamily(r)
		switch {
		case unquoted:
			// Undelimited name: the address may be the user's text, and a
			// bad one must not hide the failure. One claimed valid
			// address is kept as a candidate only.
			out.ambiguous = true
			if ok && strings.Count(rest, " from") == 1 {
				out.candidate = a.String()
			}
		case !ok:
			return auditResult{}, parse.Malformed
		default:
			out.remote = a
		}
	}
	service := ""
	if strings.HasPrefix(rest, " for ") {
		w := rest[len(" for "):]
		if j := strings.IndexAny(w, " .["); j >= 0 {
			w = w[:j]
		}
		if token(w, 1, 32, "_-") {
			service = strings.ToLower(w)
		}
	}
	out.service = service
	return out, parse.Parsed
}

// validUser: 1..MaxTextLen bytes, no leading/trailing space. Content is
// sanitized later; it is not otherwise restricted because GUI user names
// are free text.
func validUser(u string) bool {
	return len(u) >= 1 && len(u) <= event.MaxTextLen && u[0] != ' ' && u[len(u)-1] != ' '
}

func anyFamily(s string) (netip.Addr, bool) {
	if a, ok := addr(s, 4); ok {
		return a, true
	}
	return addr(s, 6)
}
