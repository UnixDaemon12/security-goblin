package linux

import (
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// maxCommand bounds the command attribute (bytes, after sanitizing).
const maxCommand = 256

// Sudo parses privilege elevation by sudo (1.8/1.9), su (util-linux,
// shadow-utils, BusyBox) and OpenDoas. Every recognised line becomes
// auth.privilege with Subject = the invoking user and Attr target_user.
//
// sudo: "USER : TTY=.. ; PWD=.. ; USER=root ; COMMAND=.." is success (Attrs
// target_user, command, tty). "USER : N incorrect password attempt(s) ; ..",
// "USER : user NOT in sudoers ; ..", "USER : command not allowed ; ..",
// "USER : a password is required ; .." and "USER : user NOT authorized on
// host ; .." are failures with Attr reason. PAM "authentication failure" for
// service sudo/sudo-i is a failure.
//
// su: PAM "session opened for user T by U(uid=N)" is success, PAM
// "authentication failure" (ruser=U user=T) is failure, "FAILED SU (to T) U
// on TTY", "FAILED su for T by U", "- TTY U:T" are failures, "Successful su
// for T by U" and "+ TTY U:T" are successes.
//
// doas: "U ran command C as T from DIR" is success, "failed auth for U" and
// "command not permitted for U: C" are failures.
//
// Lines that duplicate a recognised line (sudo PAM sessions, util-linux
// "(to T) U on TTY") are Ignored. Other lines are Unsupported, so new
// formats show up in the unsupported count rather than disappearing.
//
// Field injection: sudo's PWD and COMMAND and doas's command and directory
// are free text, so a line whose fields can be split more than one way
// (two USER=/COMMAND= fields, or two " as T from " candidates) keeps its
// outcome and subject but carries Attrs ambiguous=true and fields (the raw
// field list, cut to 256 bytes) instead of target_user and command.
//
// Not guaranteed: that "command" is free of secrets (it is what sudo/doas
// logged, sanitized and cut to 256 bytes), or that a cut command is
// complete (Attr command_truncated=true is set when it was cut).
type Sudo struct{}

func (Sudo) Name() string    { return "linux.sudo" }
func (Sudo) Version() uint16 { return 2 }

func sudoApp(n string) (string, bool) {
	switch n {
	case "sudo":
		return "sudo", true
	case "su":
		return "su", true
	case "doas":
		return "doas", true
	}
	return "", false
}

func (p Sudo) Parse(rec *parse.Record) (event.Event, parse.Result) {
	if rec == nil {
		return event.Event{}, parse.Unsupported
	}
	n, body, ok := program(rec)
	if !ok {
		return event.Event{}, parse.Unsupported
	}
	app, ok := sudoApp(n)
	if !ok {
		return event.Event{}, parse.Unsupported
	}
	msg, repeat := unwrapRepeat(string(body))
	msg = strings.TrimLeft(msg, " ")

	var e event.Event // base fields are filled by finish, only for Parsed lines
	e.App = app
	e.Kind = event.AuthPrivilege
	b := newAttrs()
	var res parse.Result
	switch {
	case strings.HasPrefix(msg, "pam_"):
		res = privPAM(&e, &b, msg)
	case app == "sudo":
		res = sudoLine(&e, &b, msg)
	case app == "su":
		res = suLine(&e, &b, msg)
	default:
		res = doasLine(&e, &b, msg)
	}
	if res != parse.Parsed {
		return event.Event{}, res
	}
	if repeat != "" {
		b.add("repeat", repeat)
	}
	e.Attrs = b.list()
	return finish(p, rec, &e)
}

func addCommand(b *attrs, c string) { addBounded(b, "command", c) }

// addBounded adds key=v cut to maxCommand bytes on a rune boundary, with
// key_truncated=true when cut.
func addBounded(b *attrs, key, c string) {
	if c == "" {
		return
	}
	if len(c) > maxCommand {
		k := maxCommand
		for k > 0 && c[k]&0xC0 == 0x80 { // back off to a rune boundary
			k--
		}
		b.add(key, c[:k])
		b.add(key+"_truncated", "true")
		return
	}
	b.add(key, c)
}

// sudoLine parses "USER : FIELD ; FIELD ; ... ; COMMAND=...".
func sudoLine(e *event.Event, b *attrs, s string) parse.Result {
	i := strings.Index(s, " : ")
	if i < 0 {
		return parse.Unsupported
	}
	user, rest := s[:i], s[i+3:]
	u, ok := name(user)
	if !ok || strings.IndexByte(user, ' ') >= 0 {
		return parse.Malformed
	}
	if strings.HasPrefix(rest, "(command continued)") {
		return parse.Ignored
	}
	var reason, attempts string
	first := rest
	if j := strings.Index(rest, " ; "); j >= 0 {
		first = rest[:j]
	}
	switch {
	case isSudoKey(first):
		// success: fields start immediately
	case first == "user NOT in sudoers":
		reason = "not_in_sudoers"
	case first == "command not allowed":
		reason = "command_not_allowed"
	case first == "a password is required":
		reason = "password_required"
	case first == "user NOT authorized on host":
		reason = "not_authorized_on_host"
	case strings.HasSuffix(first, " incorrect password attempts"), strings.HasSuffix(first, " incorrect password attempt"):
		n := first[:strings.IndexByte(first, ' ')]
		if !digits(n, 6) {
			return parse.Malformed
		}
		reason, attempts = "bad_password", n
	default:
		return parse.Unsupported
	}
	var target, tty, command string
	haveCmd := false
	f := rest
	if reason != "" {
		f = strings.TrimPrefix(rest[len(first):], " ; ")
	}
	// PWD (any directory name) comes before USER and COMMAND (any argument)
	// comes last, so both can carry " ; USER=x ; COMMAND=y". sudo does not
	// escape them, so a line with more than one USER= or COMMAND= field
	// cannot be split without guessing: keep the event, flag it, and keep
	// the whole field list instead of a target or command.
	if ambiguousSudo(f) {
		e.Subject = u
		e.Outcome = event.OutcomeSuccess
		if reason != "" {
			e.Outcome = event.OutcomeFailure
			b.add("reason", reason)
			b.add("attempts", attempts)
		}
		if t, ok := strings.CutPrefix(f, "TTY="); ok {
			if j := strings.Index(t, " ; "); j >= 0 && token(t[:j], 64) {
				b.add("tty", t[:j])
			}
		}
		b.add("ambiguous", "true")
		addBounded(b, "fields", f)
		return parse.Parsed
	}
	for f != "" {
		if c, ok := strings.CutPrefix(f, "COMMAND="); ok {
			command, haveCmd = c, true // COMMAND is last and may contain " ; "
			break
		}
		field := f
		if j := strings.Index(f, " ; "); j >= 0 {
			field, f = f[:j], f[j+3:]
		} else {
			f = ""
		}
		switch {
		case strings.HasPrefix(field, "USER="):
			target = field[len("USER="):]
		case strings.HasPrefix(field, "TTY="):
			tty = field[len("TTY="):]
		}
	}
	if reason == "" && !haveCmd {
		return parse.Malformed
	}
	e.Subject = u
	if reason == "" {
		e.Outcome = event.OutcomeSuccess
	} else {
		e.Outcome = event.OutcomeFailure
		b.add("reason", reason)
		b.add("attempts", attempts)
	}
	if target != "" {
		t, ok := name(target)
		if !ok {
			return parse.Malformed
		}
		b.add("target_user", t)
	}
	if token(tty, 64) {
		b.add("tty", tty)
	}
	addCommand(b, command)
	return parse.Parsed
}

// ambiguousSudo reports a field list with more than one USER= or COMMAND=
// field.
func ambiguousSudo(f string) bool {
	users, cmds := 0, 0
	for {
		switch {
		case strings.HasPrefix(f, "USER="):
			users++
		case strings.HasPrefix(f, "COMMAND="):
			cmds++
		}
		j := strings.Index(f, " ; ")
		if j < 0 {
			return users > 1 || cmds > 1
		}
		f = f[j+3:]
	}
}

func isSudoKey(f string) bool {
	for _, k := range [...]string{"TTY=", "PWD=", "USER=", "GROUP=", "TSID=", "ENV=", "COMMAND=", "CHROOT=", "CWD="} {
		if strings.HasPrefix(f, k) {
			return true
		}
	}
	return false
}

// privPAM handles PAM lines for sudo, sudo-i, su and su-l.
func privPAM(e *event.Event, b *attrs, s string) parse.Result {
	svc, typ, rest, ok := pamService(s)
	if !ok {
		return parse.Unsupported
	}
	isSu := svc == "su" || svc == "su-l"
	if !isSu && svc != "sudo" && svc != "sudo-i" {
		return parse.Unsupported
	}
	switch {
	case typ == "auth" && strings.HasPrefix(rest, "authentication failure;"):
		e.Outcome = event.OutcomeFailure
		b.add("reason", "bad_password")
		user, _ := pamField(rest, "user=", true)
		ruser, _ := pamField(rest, "ruser=", false)
		if ruser == "" {
			ruser, _ = pamField(rest, "logname=", false)
		}
		if isSu {
			// su: user= is the target account, ruser= the caller.
			if ruser != "" {
				u, ok := name(ruser)
				if !ok {
					return parse.Malformed
				}
				e.Subject = u
			}
			if user != "" {
				t, ok := name(user)
				if !ok {
					return parse.Malformed
				}
				b.add("target_user", t)
			}
		} else {
			// sudo authenticates the invoking user.
			who := user
			if who == "" {
				who = ruser
			}
			u, ok := name(who)
			if !ok {
				return parse.Malformed
			}
			e.Subject = u
		}
		if tty, ok := pamField(rest, "tty=", false); ok && token(tty, 64) {
			b.add("tty", tty)
		}
		return parse.Parsed
	case isSu && typ == "session" && strings.HasPrefix(rest, "session opened for user "):
		r := rest[len("session opened for user "):]
		i := strings.LastIndex(r, " by ")
		if i < 0 {
			return parse.Malformed
		}
		target, _ := stripUID(r[:i])
		actor, uid := stripUID(r[i+len(" by "):])
		t, ok := name(target)
		if !ok {
			return parse.Malformed
		}
		e.Outcome = event.OutcomeSuccess
		if actor != "" {
			u, ok := name(actor)
			if !ok {
				return parse.Malformed
			}
			e.Subject = u
		}
		b.add("target_user", t)
		b.add("by_uid", uid)
		return parse.Parsed
	}
	return parse.Ignored
}

func suLine(e *event.Event, b *attrs, s string) parse.Result {
	switch {
	case strings.HasPrefix(s, "FAILED SU (to "):
		return suTo(e, b, s[len("FAILED SU (to "):], event.OutcomeFailure)
	case strings.HasPrefix(s, "(to "):
		return parse.Ignored // util-linux success line; the PAM session line is the event
	case strings.HasPrefix(s, "FAILED su for "):
		return suFor(e, b, s[len("FAILED su for "):], event.OutcomeFailure)
	case strings.HasPrefix(s, "Successful su for "):
		return suFor(e, b, s[len("Successful su for "):], event.OutcomeSuccess)
	case strings.HasPrefix(s, "+ "):
		return suShort(e, b, s[2:], event.OutcomeSuccess)
	case strings.HasPrefix(s, "- "):
		return suShort(e, b, s[2:], event.OutcomeFailure)
	}
	return parse.Unsupported
}

// The target T in su lines is whatever the caller typed; the caller U and
// the tty are the system's. Lines are therefore split from the side of the
// trusted fields, and U must be a single token without ':'.

// suTo parses "T) U on TTY" (or "T) U").
func suTo(e *event.Event, b *attrs, s string, o event.Outcome) parse.Result {
	head, tty := s, ""
	if j := strings.LastIndex(s, " on "); j >= 0 {
		head, tty = s[:j], s[j+len(" on "):]
	}
	i := strings.LastIndex(head, ") ")
	if i < 0 {
		return parse.Malformed
	}
	return suSet(e, b, head[i+2:], head[:i], tty, o)
}

// suFor parses "T by U".
func suFor(e *event.Event, b *attrs, s string, o event.Outcome) parse.Result {
	i := strings.LastIndex(s, " by ")
	if i < 0 {
		return parse.Malformed
	}
	return suSet(e, b, s[i+len(" by "):], s[:i], "", o)
}

// suShort parses "TTY U:T" (BusyBox and shadow-utils su).
func suShort(e *event.Event, b *attrs, s string, o event.Outcome) parse.Result {
	i := strings.IndexByte(s, ' ')
	if i < 0 {
		return parse.Malformed
	}
	tty, pair := s[:i], s[i+1:]
	j := strings.IndexByte(pair, ':')
	if j < 0 {
		return parse.Malformed
	}
	return suSet(e, b, pair[:j], pair[j+1:], tty, o)
}

func suSet(e *event.Event, b *attrs, user, target, tty string, o event.Outcome) parse.Result {
	u, ok := name(user)
	if !ok || strings.ContainsAny(user, " :") {
		return parse.Malformed
	}
	t, ok := name(target)
	if !ok {
		return parse.Malformed
	}
	e.Subject, e.Outcome = u, o
	if o == event.OutcomeFailure {
		b.add("reason", "bad_password")
	}
	b.add("target_user", t)
	if token(tty, 64) {
		b.add("tty", tty)
	}
	return parse.Parsed
}

func doasLine(e *event.Event, b *attrs, s string) parse.Result {
	switch {
	case strings.HasPrefix(s, "failed auth for "):
		u, ok := name(s[len("failed auth for "):])
		if !ok {
			return parse.Malformed
		}
		e.Subject, e.Outcome = u, event.OutcomeFailure
		b.add("reason", "bad_password")
		return parse.Parsed
	case strings.HasPrefix(s, "command not permitted for "):
		r := s[len("command not permitted for "):]
		i := strings.Index(r, ": ")
		if i < 0 {
			return parse.Malformed
		}
		u, ok := name(r[:i])
		if !ok {
			return parse.Malformed
		}
		e.Subject, e.Outcome = u, event.OutcomeFailure
		b.add("reason", "command_not_allowed")
		addCommand(b, r[i+2:])
		return parse.Parsed
	}
	i := strings.Index(s, " ran command ")
	if i < 0 {
		return parse.Unsupported
	}
	u, ok := name(s[:i])
	if !ok || strings.IndexByte(s[:i], ' ') >= 0 {
		return parse.Malformed
	}
	r := s[i+len(" ran command "):]
	// "C as T from DIR": C and DIR are free text, T is an account name.
	// Every " as T from " with a single-token T is a candidate; more than
	// one cannot be resolved without guessing.
	at, n := -1, 0
	for k := 0; k < len(r); {
		j := strings.Index(r[k:], " as ")
		if j < 0 {
			break
		}
		j += k
		t := r[j+len(" as "):]
		if sp := strings.IndexByte(t, ' '); sp > 0 && strings.HasPrefix(t[sp:], " from ") {
			if _, ok := name(t[:sp]); ok {
				at = j
				n++
			}
		}
		k = j + 1
	}
	switch {
	case n == 0:
		return parse.Malformed
	case n > 1:
		e.Subject, e.Outcome = u, event.OutcomeSuccess
		b.add("ambiguous", "true")
		addBounded(b, "fields", r)
		return parse.Parsed
	}
	t := r[at+len(" as "):]
	t = t[:strings.IndexByte(t, ' ')]
	tn, _ := name(t)
	e.Subject, e.Outcome = u, event.OutcomeSuccess
	b.add("target_user", tn)
	addCommand(b, r[:at])
	return parse.Parsed
}
