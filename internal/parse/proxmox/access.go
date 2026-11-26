package proxmox

import (
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// Access is the "proxmox.access" parser for identity and permission changes.
//
// Stock Proxmox VE is not known to the author to write user/ACL/token changes
// to syslog, so two shapes are handled, both labeled:
//
//  1. BELIEVED pveproxy access log line (/var/log/pveproxy/access.log), when
//     shipped as a log line:
//     <addr> - <userid|-> [<time>] "<METHOD> <path> HTTP/<v>" <status> <size>
//     Writes (POST, PUT, DELETE, PATCH) under /api2/json/access/ or
//     /api2/extjs/access/ become events; Subject is the authenticated user
//     (empty for "-"), RemoteAddr the unmapped client address, Outcome from
//     the HTTP status (2xx Success, 4xx/5xx Failure). The query string is
//     dropped. Paths under access/users/<id>/token, access/users/<id>/tfa,
//     access/password and access/tfa map to CredentialChange; other access
//     writes (users, groups, roles, acl, domains, ...) map to AccountChange.
//     Reads, sign-in ticket requests (POST access/ticket, which the
//     proxmox.auth syslog line already covers) and writes outside access/
//     are Ignored. Attr format=believed.
//  2. INFERRED syslog shape "[<actor> ]<verb> <object>[ <target>]" with verb
//     create|update|delete|remove|add|set|change and object
//     user|group|role|acl|realm|token|password|tfa. Subject is the actor when
//     present, else the target; attr target holds the sanitized target.
//     Attr format=inferred. This shape may never occur on stock nodes.
//
// Not guaranteed: an access-log line says a request was made and what status
// was returned, not exactly what changed. Request bodies are never seen.
type Access struct{}

func (Access) Name() string    { return "proxmox.access" }
func (Access) Version() uint16 { return parserVersion }

const maxAPIPath = 256

func (p Access) Parse(rec *parse.Record) (event.Event, parse.Result) {
	app, msg, appOK := message(rec)
	if !appOK {
		return event.Event{}, parse.Unsupported
	}
	if e, res, matched := p.accessLog(rec, app, msg); matched {
		return e, res
	}
	return p.syslogChange(rec, app, msg)
}

// accessLog parses the pveproxy access log shape. matched is false when the
// line does not look like an access log line at all.
func (p Access) accessLog(rec *parse.Record, app, msg string) (event.Event, parse.Result, bool) {
	sp := strings.IndexByte(msg, ' ')
	if sp < 2 || sp > 64 {
		return event.Event{}, parse.Unsupported, false
	}
	addr, ok := parseHost(msg[:sp])
	if !ok || !strings.HasPrefix(msg[sp:], " - ") {
		return event.Event{}, parse.Unsupported, false
	}
	// From here on the line claims to be an access log line.
	rest := msg[sp+3:]
	sp = strings.IndexByte(rest, ' ')
	if sp < 1 {
		return event.Event{}, parse.Malformed, true
	}
	user := rest[:sp]
	if user == "-" {
		user = ""
	} else if !validUserID(user) {
		return event.Event{}, parse.Malformed, true
	}
	rest = rest[sp+1:]
	if len(rest) == 0 || rest[0] != '[' {
		return event.Event{}, parse.Malformed, true
	}
	end := strings.Index(rest, "] \"")
	if end < 0 || end > 64 {
		return event.Event{}, parse.Malformed, true
	}
	rest = rest[end+3:]
	q := strings.IndexByte(rest, '"')
	if q < 0 {
		return event.Event{}, parse.Malformed, true
	}
	req, tail := rest[:q], strings.TrimLeft(rest[q+1:], " ")
	m := strings.IndexByte(req, ' ')
	h := strings.LastIndex(req, " HTTP/")
	if m < 1 || m > 10 || h <= m {
		return event.Event{}, parse.Malformed, true
	}
	method, target := req[:m], req[m+1:h]
	if !upperASCII(method) || target == "" || strings.IndexByte(target, ' ') >= 0 {
		return event.Event{}, parse.Malformed, true
	}
	if len(tail) < 3 || !isDigits(tail[:3], 3) || (len(tail) > 3 && tail[3] != ' ') {
		return event.Event{}, parse.Malformed, true
	}
	status := tail[:3]

	switch method {
	case "POST", "PUT", "DELETE", "PATCH":
	default:
		return event.Event{}, parse.Ignored, true
	}
	if qi := strings.IndexByte(target, '?'); qi >= 0 {
		target = target[:qi]
	}
	var sub string
	switch {
	case strings.HasPrefix(target, "/api2/json/access/"):
		sub = target[len("/api2/json/access/"):]
	case strings.HasPrefix(target, "/api2/extjs/access/"):
		sub = target[len("/api2/extjs/access/"):]
	default:
		return event.Event{}, parse.Ignored, true
	}
	object := sub
	if i := strings.IndexByte(sub, '/'); i >= 0 {
		object = sub[:i]
	}
	if object == "ticket" || object == "" {
		return event.Event{}, parse.Ignored, true
	}

	e := parse.Base(p, rec)
	fillApp(&e, app)
	e.Kind = event.AccountChange
	switch {
	case object == "password", object == "tfa",
		object == "users" && (strings.Contains(sub, "/token") || strings.Contains(sub, "/tfa")):
		e.Kind = event.CredentialChange
	}
	switch status[0] {
	case '2':
		e.Outcome = event.OutcomeSuccess
	case '4', '5':
		e.Outcome = event.OutcomeFailure
	}
	e.Subject = user
	e.RemoteAddr = addr
	e.Attrs = []event.Attr{
		{Key: "method", Value: method},
		{Key: "object", Value: sanitizeBounded(object, 32)},
		{Key: "api_path", Value: sanitizeBounded(target, maxAPIPath)},
		{Key: "http_status", Value: status},
		{Key: "format", Value: "believed"},
	}
	return e, parse.Parsed, true
}

// syslogChange parses the INFERRED "<verb> <object> <target>" shape.
func (p Access) syslogChange(rec *parse.Record, app, msg string) (event.Event, parse.Result) {
	actor, msg, hasActor, actorOK := actorPrefix(msg)
	sp := strings.IndexByte(msg, ' ')
	if sp < 0 {
		return event.Event{}, parse.Unsupported
	}
	verb := msg[:sp]
	switch verb {
	case "create", "update", "delete", "remove", "add", "set", "change":
	default:
		return event.Event{}, parse.Unsupported
	}
	rest := msg[sp+1:]
	object := rest
	if i := strings.IndexByte(rest, ' '); i >= 0 {
		object, rest = rest[:i], rest[i+1:]
	} else {
		rest = ""
	}
	var kind event.Kind
	switch object {
	case "user", "group", "role", "acl", "realm":
		kind = event.AccountChange
	case "token", "password", "tfa":
		kind = event.CredentialChange
	default:
		return event.Event{}, parse.Unsupported
	}
	if hasActor && !actorOK {
		return event.Event{}, parse.Malformed
	}
	target := extractTarget(rest)
	e := parse.Base(p, rec)
	fillApp(&e, app)
	e.Kind = kind
	if actor != "" {
		e.Subject = actor
	} else if validUserID(target) {
		e.Subject = target
	}
	attrs := make([]event.Attr, 0, 4)
	attrs = append(attrs, event.Attr{Key: "action", Value: verb}, event.Attr{Key: "object", Value: object})
	if target != "" {
		attrs = append(attrs, event.Attr{Key: "target", Value: target})
	}
	attrs = append(attrs, event.Attr{Key: "format", Value: "inferred"})
	e.Attrs = attrs
	return e, parse.Parsed
}

// extractTarget returns a sanitized target: the first quoted '...' value if
// the text starts with one (after an optional "for user "), else the first
// whitespace-separated word, bounded to event.MaxTextLen.
func extractTarget(s string) string {
	s = strings.TrimLeft(s, " ")
	s = strings.TrimPrefix(s, "for user ")
	if len(s) > 0 && s[0] == '\'' {
		if j := strings.IndexByte(s[1:], '\''); j >= 0 {
			return sanitizeBounded(s[1:1+j], event.MaxTextLen)
		}
		s = s[1:]
	}
	if i := strings.IndexByte(s, ' '); i >= 0 {
		s = s[:i]
	}
	return sanitizeBounded(s, event.MaxTextLen)
}

func upperASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return len(s) > 0
}
