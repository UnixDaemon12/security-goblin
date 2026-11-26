package proxmox

import (
	"net/netip"
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// Auth is the "proxmox.auth" parser for Proxmox VE sign-in results.
//
// Recognised formats:
//
//   - VERIFIED-PUBLIC failure (pvedaemon, also pveproxy):
//     "authentication failure; rhost=<addr> user=<userid> msg=<text>"
//     -> AuthAttempt/Failure. RemoteAddr is the unmapped rhost
//     (::ffff:203.0.113.5 becomes 203.0.113.5; an IPv6 zone is dropped).
//     An rhost that is not an IP address leaves RemoteAddr unset and sets
//     attr rhost=unparsed. user may be empty.
//   - VERIFIED-PUBLIC success: "[<actor> ]successful auth for user '<userid>'"
//     -> AuthAttempt/Success. The line carries no address, so RemoteAddr is
//     unset.
//
// Attr method is "token" when the user id contains '!' (API token; INFERRED
// that token failures use this line), "tfa" when the failure text mentions a
// second factor (TFA/TOTP/WebAuthn/U2F/Yubico/recovery; INFERRED wording),
// otherwise "password" (meaning "not identified as token or TFA").
//
// A failure line whose user id is not a valid Proxmox id (for example
// "root" without a realm, as API clients may send) is kept with the id
// sanitized and cut to 128 bytes and Attr user_invalid or user_truncated.
// rsyslog's "message repeated N times: [ ... ]" wrapper is removed and N
// kept in Attr repeat.
//
// Not guaranteed: the user id and rhost are claims from the log line.
type Auth struct{}

func (Auth) Name() string    { return "proxmox.auth" }
func (Auth) Version() uint16 { return authVersion }

// authVersion is proxmox.auth's own version: v2 keeps odd failure user ids
// and unwraps rsyslog repeat lines.
const authVersion = 2

const (
	authFailPrefix = "authentication failure;"
	authOKPrefix   = "successful auth for user '"
)

func (p Auth) Parse(rec *parse.Record) (event.Event, parse.Result) {
	app, msg, appOK := message(rec)
	if !appOK {
		return event.Event{}, parse.Unsupported
	}
	msg, repeat := parse.UnwrapRepeat(msg)
	actor, msg, hasActor, actorOK := actorPrefix(msg)
	switch {
	case strings.HasPrefix(msg, authFailPrefix):
		if hasActor && !actorOK {
			return event.Event{}, parse.Malformed
		}
		return p.failure(rec, app, msg[len(authFailPrefix):], repeat)
	case strings.HasPrefix(msg, authOKPrefix):
		if hasActor && !actorOK {
			return event.Event{}, parse.Malformed
		}
		return p.success(rec, app, actor, msg[len(authOKPrefix):], repeat)
	}
	return event.Event{}, parse.Unsupported
}

func (p Auth) failure(rec *parse.Record, app, rest, repeat string) (event.Event, parse.Result) {
	rest = strings.TrimLeft(rest, " ")
	if !strings.HasPrefix(rest, "rhost=") {
		return event.Event{}, parse.Malformed
	}
	rest = rest[len("rhost="):]
	sp := strings.IndexByte(rest, ' ')
	if sp < 0 {
		return event.Event{}, parse.Malformed
	}
	rhost := rest[:sp]
	rest = strings.TrimLeft(rest[sp:], " ")
	if !strings.HasPrefix(rest, "user=") {
		return event.Event{}, parse.Malformed
	}
	rest = rest[len("user="):]
	mi := strings.Index(rest, " msg=")
	var user, text string
	switch {
	case mi >= 0:
		user, text = rest[:mi], rest[mi+len(" msg="):]
	case strings.HasPrefix(rest, "msg="): // empty user, single space
		text = rest[len("msg="):]
	default:
		return event.Event{}, parse.Malformed
	}
	user = strings.TrimRight(user, " ")

	e := parse.Base(p, rec)
	fillApp(&e, app)
	e.Kind = event.AuthAttempt
	e.Outcome = event.OutcomeFailure
	attrs := make([]event.Attr, 0, 6)
	// The user id on a failure line is whatever the client sent. An id
	// that is not a valid Proxmox id (no realm, quotes, oversize) is kept,
	// sanitized and cut, with a flag, so odd names cannot hide a failure.
	subj, cut := parse.FailureSubject(user)
	e.Subject = subj
	switch {
	case cut:
		attrs = append(attrs, event.Attr{Key: "user_truncated", Value: "true"})
	case user != "" && !validUserID(user):
		attrs = append(attrs, event.Attr{Key: "user_invalid", Value: "true"})
	}
	if a, ok := parseHost(rhost); ok {
		e.RemoteAddr = a
	} else {
		attrs = append(attrs, event.Attr{Key: "rhost", Value: "unparsed"})
	}
	attrs = append(attrs, event.Attr{Key: "method", Value: authMethod(user, text)})
	if text != "" {
		attrs = append(attrs, event.Attr{Key: "reason", Value: sanitizeBounded(text, event.MaxTextLen)})
	}
	if repeat != "" {
		attrs = append(attrs, event.Attr{Key: "repeat", Value: repeat})
	}
	e.Attrs = attrs
	if e.Validate() != nil {
		return event.Event{}, parse.Malformed
	}
	return e, parse.Parsed
}

func (p Auth) success(rec *parse.Record, app, actor, rest, repeat string) (event.Event, parse.Result) {
	q := strings.IndexByte(rest, '\'')
	if q < 0 || strings.TrimRight(rest[q+1:], " ") != "" || !validUserID(rest[:q]) {
		return event.Event{}, parse.Malformed
	}
	user := rest[:q]
	e := parse.Base(p, rec)
	fillApp(&e, app)
	e.Kind = event.AuthAttempt
	e.Outcome = event.OutcomeSuccess
	e.Subject = user
	attrs := make([]event.Attr, 0, 2)
	attrs = append(attrs, event.Attr{Key: "method", Value: authMethod(user, "")})
	if actor != "" && actor != user {
		attrs = append(attrs, event.Attr{Key: "actor", Value: actor})
	}
	if repeat != "" {
		attrs = append(attrs, event.Attr{Key: "repeat", Value: repeat})
	}
	e.Attrs = attrs
	return e, parse.Parsed
}

// parseHost parses an rhost value as an IP address, dropping any zone and
// unmapping IPv4-mapped IPv6. Bounded to 64 bytes before parsing.
func parseHost(s string) (netip.Addr, bool) {
	if len(s) == 0 || len(s) > 64 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone("").Unmap(), true
}

func authMethod(user, text string) string {
	if strings.IndexByte(user, '!') >= 0 {
		return "token"
	}
	if len(text) > 256 {
		text = text[:256]
	}
	for _, w := range [...]string{"tfa", "totp", "webauthn", "u2f", "yubico", "second factor", "recovery key"} {
		if containsFold(text, w) {
			return "tfa"
		}
	}
	return "password"
}

// fillApp sets App from the stripped body prefix when the record had none.
func fillApp(e *event.Event, app string) {
	if e.App == "" {
		e.App = app
	}
}
