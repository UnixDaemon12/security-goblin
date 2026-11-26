package proxmox

import (
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// Tasks is the "proxmox.tasks" parser for Proxmox VE task lines.
//
// Recognised formats:
//
//   - VERIFIED-PUBLIC "[<actor> ]starting task <UPID>" -> attr phase=start,
//     status=started, Outcome unknown.
//   - VERIFIED-PUBLIC "[<actor> ]end task <UPID> <status>" -> phase=end.
//     Status "OK" -> Success; "WARNINGS: n" -> Success with status=warnings;
//     anything else -> Failure with status=error and a sanitized, bounded
//     detail attr (the error text is untrusted).
//   - BELIEVED task index line "<UPID> <8 hex endtime> <status>" as found in
//     /var/log/pve/tasks/index, when shipped as log lines; attr
//     format=believed.
//   - BELIEVED "[<actor> ]update VM <vmid>: <args>" and "update CT ..." ->
//     ConfigChange with attr options listing only the option names
//     (for example "memory,net0"). Option values are never kept because they
//     can carry secrets (for example cloud-init passwords).
//
// UPID task types map as follows; the Subject is the user in the UPID:
//
//   - qmstart qmstop qmshutdown qmreboot qmreset qmsuspend qmresume qmigrate
//     vzstart vzstop vzshutdown vzreboot vzsuspend vzresume vzmigrate
//     -> ServiceState.
//   - qmcreate qmdestroy qmclone qmrestore vzcreate vzdestroy vzclone
//     vzrestore -> ConfigChange.
//   - any other well-formed UPID -> Ignored (for example vzdump, vncproxy,
//     aptupdate). A line that starts like a task line but carries an invalid
//     UPID is Malformed.
//
// Not guaranteed: the task outcome is as logged; a missing end line does not
// mean the task is still running. Proxmox Backup Server task lines are not
// handled.
type Tasks struct{}

func (Tasks) Name() string    { return "proxmox.tasks" }
func (Tasks) Version() uint16 { return parserVersion }

const (
	startTaskPrefix = "starting task "
	endTaskPrefix   = "end task "
	maxDetail       = 128
	maxOptions      = 256
)

func (p Tasks) Parse(rec *parse.Record) (event.Event, parse.Result) {
	app, msg, appOK := message(rec)
	if !appOK {
		return event.Event{}, parse.Unsupported
	}
	actor, msg, hasActor, actorOK := actorPrefix(msg)
	var phase string
	switch {
	case strings.HasPrefix(msg, startTaskPrefix):
		phase, msg = "start", msg[len(startTaskPrefix):]
	case strings.HasPrefix(msg, endTaskPrefix):
		phase, msg = "end", msg[len(endTaskPrefix):]
	case strings.HasPrefix(msg, "UPID:") && !hasActor:
		return p.index(rec, app, msg)
	case strings.HasPrefix(msg, "update VM ") || strings.HasPrefix(msg, "update CT "):
		if hasActor && !actorOK {
			return event.Event{}, parse.Malformed
		}
		return p.update(rec, app, actor, msg)
	default:
		return event.Event{}, parse.Unsupported
	}
	if hasActor && !actorOK {
		return event.Event{}, parse.Malformed
	}
	u, n, ok := ParseUPID(msg)
	if !ok {
		return event.Event{}, parse.Malformed
	}
	rest := msg[n:]
	if phase == "start" {
		if strings.TrimRight(rest, " ") != "" {
			return event.Event{}, parse.Malformed
		}
		return p.task(rec, app, actor, u, phase, "", "")
	}
	status := strings.TrimSpace(rest)
	if status == "" {
		return event.Event{}, parse.Malformed
	}
	return p.task(rec, app, actor, u, phase, status, "")
}

// index handles "<UPID> <endtime hex> <status>".
func (p Tasks) index(rec *parse.Record, app, msg string) (event.Event, parse.Result) {
	u, n, ok := ParseUPID(msg)
	if !ok {
		return event.Event{}, parse.Malformed
	}
	rest := msg[n:]
	if len(rest) < 1+8+2 || rest[0] != ' ' {
		return event.Event{}, parse.Malformed
	}
	if !isHex(rest[1:9]) || rest[9] != ' ' {
		return event.Event{}, parse.Malformed
	}
	status := strings.TrimSpace(rest[10:])
	if status == "" {
		return event.Event{}, parse.Malformed
	}
	return p.task(rec, app, "", u, "end", status, "believed")
}

func (p Tasks) task(rec *parse.Record, app, actor string, u UPID, phase, status, format string) (event.Event, parse.Result) {
	var kind event.Kind
	switch u.Type {
	case "qmstart", "qmstop", "qmshutdown", "qmreboot", "qmreset", "qmsuspend", "qmresume", "qmigrate",
		"vzstart", "vzstop", "vzshutdown", "vzreboot", "vzsuspend", "vzresume", "vzmigrate":
		kind = event.ServiceState
	case "qmcreate", "qmdestroy", "qmclone", "qmrestore", "vzcreate", "vzdestroy", "vzclone", "vzrestore":
		kind = event.ConfigChange
	default:
		return event.Event{}, parse.Ignored
	}
	e := parse.Base(p, rec)
	fillApp(&e, app)
	e.Kind = kind
	e.Subject = u.User
	attrs := make([]event.Attr, 0, 8)
	attrs = append(attrs, event.Attr{Key: "task", Value: u.Type})
	if isDigits(u.ID, 10) {
		attrs = append(attrs, event.Attr{Key: "vmid", Value: u.ID})
	} else if u.ID != "" {
		attrs = append(attrs, event.Attr{Key: "task_id", Value: u.ID})
	}
	attrs = append(attrs, event.Attr{Key: "node", Value: u.Node}, event.Attr{Key: "phase", Value: phase})
	switch {
	case phase == "start":
		attrs = append(attrs, event.Attr{Key: "status", Value: "started"})
	case status == "OK":
		e.Outcome = event.OutcomeSuccess
		attrs = append(attrs, event.Attr{Key: "status", Value: "ok"})
	case strings.HasPrefix(status, "WARNINGS"):
		e.Outcome = event.OutcomeSuccess
		attrs = append(attrs, event.Attr{Key: "status", Value: "warnings"})
	default:
		e.Outcome = event.OutcomeFailure
		attrs = append(attrs, event.Attr{Key: "status", Value: "error"},
			event.Attr{Key: "detail", Value: sanitizeBounded(status, maxDetail)})
	}
	if actor != "" && actor != u.User {
		attrs = append(attrs, event.Attr{Key: "actor", Value: actor})
	}
	if format != "" {
		attrs = append(attrs, event.Attr{Key: "format", Value: format})
	}
	e.Attrs = attrs
	return e, parse.Parsed
}

// update handles "update VM <vmid>: <args>" / "update CT <vmid>: <args>".
func (p Tasks) update(rec *parse.Record, app, actor, msg string) (event.Event, parse.Result) {
	guest := "qemu"
	if msg[7] == 'C' {
		guest = "lxc"
	}
	rest := msg[len("update VM "):]
	c := strings.IndexByte(rest, ':')
	if c < 0 || !isDigits(rest[:c], 10) {
		return event.Event{}, parse.Malformed
	}
	vmid := rest[:c]
	e := parse.Base(p, rec)
	fillApp(&e, app)
	e.Kind = event.ConfigChange
	e.Subject = actor
	attrs := make([]event.Attr, 0, 5)
	attrs = append(attrs, event.Attr{Key: "action", Value: "update"},
		event.Attr{Key: "guest", Value: guest}, event.Attr{Key: "vmid", Value: vmid})
	if opts := optionNames(rest[c+1:]); opts != "" {
		attrs = append(attrs, event.Attr{Key: "options", Value: opts})
	}
	attrs = append(attrs, event.Attr{Key: "format", Value: "believed"})
	e.Attrs = attrs
	return e, parse.Parsed
}

// optionNames returns the comma-joined names of "-name" tokens in args,
// bounded to maxOptions bytes. Names are [a-z][a-z0-9_]{0,31}; anything else,
// and every option value, is dropped.
func optionNames(args string) string {
	var b strings.Builder
	for _, tok := range strings.Fields(args) {
		if len(tok) < 2 || tok[0] != '-' {
			continue
		}
		name := strings.TrimLeft(tok, "-")
		if !validOptName(name) {
			continue
		}
		if b.Len()+len(name)+1 > maxOptions {
			break
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(name)
	}
	return b.String()
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if _, ok := hexDigit(s[i]); !ok {
			return false
		}
	}
	return len(s) > 0
}

func validOptName(s string) bool {
	if len(s) == 0 || len(s) > 32 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// sanitizeBounded sanitizes s and bounds it to max bytes on a rune boundary.
func sanitizeBounded(s string, max int) string {
	if len(s) <= max && printableASCII(s) {
		return s // fast path: nothing to replace, no allocation
	}
	if len(s) > max*4 {
		s = s[:max*4] // bound work before sanitizing; sanitize repairs a split rune
	}
	s = event.SanitizeAttr(s)
	if len(s) <= max {
		return s
	}
	i := max
	for i > 0 && s[i]&0xc0 == 0x80 {
		i--
	}
	return s[:i]
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
