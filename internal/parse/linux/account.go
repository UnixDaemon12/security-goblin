package linux

import (
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// Account parses shadow-utils account tools (useradd, userdel, usermod,
// groupadd, groupdel, groupmod, gpasswd, passwd, chpasswd, chage). User and
// group changes become account.change; password changes and password
// lock/unlock become credential.change. Subject is the affected user (empty
// for group-only changes). Attr op names the change: create, delete,
// group_create, group_delete, group_modify, group_add, group_remove,
// group_set, rename, uid_change, gid_change, home_change, shell_change,
// expiry_change, inactive_change, password_change, password_lock,
// password_unlock.
//
// Attr privileged=true is set when a user joins or leaves a privileged
// group (see privilegedGroup), or when UID or GID 0 is assigned. Attr
// file=gshadow marks the gshadow twin of a group change, which shadow-utils
// logs as a separate line; detectors that alert on group changes should
// count either the group or the gshadow line, not both.
//
// Lines that only repeat another line's information ("group added to
// /etc/group", "removed shadow group", "group 'x' removed from /etc/...")
// are Ignored. Other lines are Unsupported. Empty or oversize names are
// Malformed.
//
// Not guaranteed: the list of privileged groups is a fixed default and does
// not know about site-specific sudoers or polkit rules; the actor is only
// recorded when the tool logs it (passwd, gpasswd).
type Account struct{}

func (Account) Name() string    { return "linux.account" }
func (Account) Version() uint16 { return 1 }

func accountApp(n string) (string, bool) {
	switch n {
	case "useradd", "userdel", "usermod", "groupadd", "groupdel", "groupmod",
		"gpasswd", "passwd", "chpasswd", "chage":
		return n, true
	}
	return "", false
}

// privilegedGroup reports groups whose members are root or root-equivalent
// on common distributions.
func privilegedGroup(g string) bool {
	switch g {
	case "sudo", "wheel", "admin", "root", "adm", "docker",
		"lxd", "incus-admin", "libvirt", "disk", "shadow":
		return true
	}
	return false
}

func (p Account) Parse(rec *parse.Record) (event.Event, parse.Result) {
	if rec == nil {
		return event.Event{}, parse.Unsupported
	}
	n, body, ok := program(rec)
	if !ok {
		return event.Event{}, parse.Unsupported
	}
	app, ok := accountApp(n)
	if !ok {
		return event.Event{}, parse.Unsupported
	}
	msg, _ := unwrapRepeat(string(body))

	var e event.Event // base fields are filled by finish, only for Parsed lines
	e.App = app
	e.Kind = event.AccountChange
	e.Outcome = event.OutcomeSuccess
	b := newAttrs()
	res := accountLine(&e, &b, msg)
	if res != parse.Parsed {
		return event.Event{}, res
	}
	e.Attrs = b.list()
	return finish(p, rec, &e)
}

func accountLine(e *event.Event, b *attrs, s string) parse.Result {
	switch {
	case strings.HasPrefix(s, "new user: "):
		return newUser(e, b, s[len("new user: "):])
	case strings.HasPrefix(s, "new group: "):
		return newGroup(e, b, s[len("new group: "):])
	case strings.HasPrefix(s, "add '"):
		return groupMember(e, b, s[len("add "):], " to ", "group_add")
	case strings.HasPrefix(s, "delete user '"):
		u, rest, ok := quoted(s[len("delete user "):])
		if !ok || rest != "" {
			return parse.Malformed
		}
		return setUser(e, b, u, "delete")
	case strings.HasPrefix(s, "delete '"):
		return groupMember(e, b, s[len("delete "):], " from ", "group_remove")
	case strings.HasPrefix(s, "removed group '"):
		g, rest, ok := quoted(s[len("removed group "):])
		if !ok || !strings.HasPrefix(rest, " owned by '") {
			return parse.Malformed
		}
		return setGroup(e, b, g, "group_delete")
	case strings.HasPrefix(s, "removed shadow group '"):
		return parse.Ignored
	case strings.HasPrefix(s, "failed adding user '"):
		u, _, ok := quoted(s[len("failed adding user "):])
		if !ok {
			return parse.Malformed
		}
		e.Outcome = event.OutcomeFailure
		return setUser(e, b, u, "create")
	case strings.HasPrefix(s, "group added to "):
		return parse.Ignored
	case strings.HasPrefix(s, "group '"):
		g, rest, ok := quoted(s[len("group "):])
		if !ok {
			return parse.Malformed
		}
		switch {
		case rest == " removed":
			return setGroup(e, b, g, "group_delete")
		case strings.HasPrefix(rest, " removed from "):
			return parse.Ignored
		}
		return parse.Unsupported
	case strings.HasPrefix(s, "group changed in /etc/group (group "):
		r := s[len("group changed in /etc/group (group "):]
		i := strings.IndexAny(r, "/,)")
		if i < 0 {
			return parse.Malformed
		}
		return setGroup(e, b, r[:i], "group_modify")
	case strings.HasPrefix(s, "group changed in "):
		return parse.Ignored
	case strings.HasPrefix(s, "change user name '"):
		old, rest, ok := quoted(s[len("change user name "):])
		if !ok {
			return parse.Malformed
		}
		nw, rest, ok := quoted(strings.TrimPrefix(rest, " to "))
		if !ok || rest != "" {
			return parse.Malformed
		}
		nn, ok := name(nw)
		if !ok {
			return parse.Malformed
		}
		if r := setUser(e, b, old, "rename"); r != parse.Parsed {
			return r
		}
		b.add("new_name", nn)
		return parse.Parsed
	case strings.HasPrefix(s, "change user '"):
		return changeUser(e, b, s[len("change user "):])
	case strings.HasPrefix(s, "lock user '"), strings.HasPrefix(s, "unlock user '"):
		op := "password_lock"
		r := s[len("lock user "):]
		if s[0] == 'u' {
			op, r = "password_unlock", s[len("unlock user "):]
		}
		u, rest, ok := quoted(r)
		if !ok || rest != " password" {
			return parse.Malformed
		}
		e.Kind = event.CredentialChange
		return setUser(e, b, u, op)
	case strings.HasPrefix(s, "user "): // gpasswd
		return gpasswdMember(e, b, s[len("user "):])
	case strings.HasPrefix(s, "members of group "):
		r := s[len("members of group "):]
		i := strings.Index(r, " set by ")
		if i < 0 {
			return parse.Malformed
		}
		rest := r[i+len(" set by "):]
		j := strings.Index(rest, " to ")
		if j < 0 {
			return parse.Malformed
		}
		if res := setGroup(e, b, r[:i], "group_set"); res != parse.Parsed {
			return res
		}
		addActor(b, rest[:j])
		b.add("members", rest[j+len(" to "):])
		return parse.Parsed
	case strings.HasPrefix(s, "pam_"):
		svc, typ, rest, ok := pamService(s)
		if !ok || (svc != "passwd" && svc != "chpasswd" && svc != "newusers") || typ != "chauthtok" {
			return parse.Unsupported
		}
		if !strings.HasPrefix(rest, "password changed for ") {
			return parse.Ignored
		}
		e.Kind = event.CredentialChange
		return setUser(e, b, rest[len("password changed for "):], "password_change")
	case strings.HasPrefix(s, "password changed for "):
		e.Kind = event.CredentialChange
		return setUser(e, b, s[len("password changed for "):], "password_change")
	case strings.HasPrefix(s, "password for '"):
		u, rest, ok := quoted(s[len("password for "):])
		if !ok || !strings.HasPrefix(rest, " changed by ") {
			return parse.Malformed
		}
		actor, rest, ok := quoted(rest[len(" changed by "):])
		if !ok || rest != "" {
			return parse.Malformed
		}
		e.Kind = event.CredentialChange
		if r := setUser(e, b, u, "password_change"); r != parse.Parsed {
			return r
		}
		addActor(b, actor)
		return parse.Parsed
	case strings.HasPrefix(s, "changed password expiry for "):
		return setUser(e, b, strings.TrimSuffix(s[len("changed password expiry for "):], "."), "expiry_change")
	}
	return parse.Unsupported
}

// quoted parses "'X'rest" and returns X and rest.
func quoted(s string) (string, string, bool) {
	if len(s) < 2 || s[0] != '\'' {
		return "", "", false
	}
	i := strings.IndexByte(s[1:], '\'')
	if i < 0 {
		return "", "", false
	}
	return s[1 : 1+i], s[2+i:], true
}

// commaField returns the value of key in "k=v, k=v, ..." lists.
func commaField(s, key string) string {
	for s != "" {
		f := s
		if i := strings.Index(s, ", "); i >= 0 {
			f, s = s[:i], s[i+2:]
		} else {
			s = ""
		}
		if v, ok := strings.CutPrefix(f, key); ok {
			return v
		}
	}
	return ""
}

func setUser(e *event.Event, b *attrs, user, op string) parse.Result {
	u, ok := name(user)
	if !ok {
		return parse.Malformed
	}
	e.Subject = u
	b.add("op", op)
	return parse.Parsed
}

func setGroup(e *event.Event, b *attrs, group, op string) parse.Result {
	g, ok := name(group)
	if !ok {
		return parse.Malformed
	}
	b.add("op", op)
	b.add("group", g)
	if privilegedGroup(group) {
		b.add("privileged", "true")
	}
	return parse.Parsed
}

func addActor(b *attrs, actor string) {
	if a, ok := name(actor); ok {
		b.add("actor", a)
	}
}

func newUser(e *event.Event, b *attrs, s string) parse.Result {
	if r := setUser(e, b, commaField(s, "name="), "create"); r != parse.Parsed {
		return r
	}
	uid, gid := commaField(s, "UID="), commaField(s, "GID=")
	if !digits(uid, 10) || !digits(gid, 10) {
		return parse.Malformed
	}
	b.add("uid", uid)
	b.add("gid", gid)
	if isZero(uid) || isZero(gid) {
		b.add("privileged", "true")
	}
	b.add("shell", commaField(s, "shell="))
	b.add("home", commaField(s, "home="))
	return parse.Parsed
}

func newGroup(e *event.Event, b *attrs, s string) parse.Result {
	g, gid := commaField(s, "name="), commaField(s, "GID=")
	if r := setGroup(e, b, g, "group_create"); r != parse.Parsed {
		return r
	}
	if !digits(gid, 10) {
		return parse.Malformed
	}
	b.add("gid", gid)
	if isZero(gid) && !privilegedGroup(g) {
		b.add("privileged", "true")
	}
	return parse.Parsed
}

func isZero(s string) bool { return strings.TrimLeft(s, "0") == "" && s != "" }

// groupMember parses "'U' SEP[shadow ]group 'G'".
func groupMember(e *event.Event, b *attrs, s, sep, op string) parse.Result {
	u, rest, ok := quoted(s)
	if !ok || !strings.HasPrefix(rest, sep) {
		return parse.Malformed
	}
	rest = rest[len(sep):]
	shadow := false
	if r, ok := strings.CutPrefix(rest, "shadow "); ok {
		rest, shadow = r, true
	}
	if !strings.HasPrefix(rest, "group ") {
		return parse.Unsupported
	}
	g, tail, ok := quoted(rest[len("group "):])
	if !ok || tail != "" {
		return parse.Malformed
	}
	if r := setUser(e, b, u, op); r != parse.Parsed {
		return r
	}
	gg, ok := name(g)
	if !ok {
		return parse.Malformed
	}
	b.add("group", gg)
	if privilegedGroup(g) {
		b.add("privileged", "true")
	}
	if shadow {
		b.add("file", "gshadow")
	}
	return parse.Parsed
}

// gpasswdMember parses "U added by A to group G" / "U removed by A from group G".
func gpasswdMember(e *event.Event, b *attrs, s string) parse.Result {
	op, mid, sep := "group_add", " added by ", " to group "
	i := strings.Index(s, mid)
	if i < 0 {
		op, mid, sep = "group_remove", " removed by ", " from group "
		if i = strings.Index(s, mid); i < 0 {
			return parse.Unsupported
		}
	}
	rest := s[i+len(mid):]
	j := strings.LastIndex(rest, sep)
	if j < 0 {
		return parse.Malformed
	}
	g := rest[j+len(sep):]
	if r := setUser(e, b, s[:i], op); r != parse.Parsed {
		return r
	}
	gg, ok := name(g)
	if !ok {
		return parse.Malformed
	}
	b.add("group", gg)
	if privilegedGroup(g) {
		b.add("privileged", "true")
	}
	addActor(b, rest[:j])
	return parse.Parsed
}

// changeUser parses "'U' FIELD from 'OLD' to 'NEW'" and "'U' password".
func changeUser(e *event.Event, b *attrs, s string) parse.Result {
	u, rest, ok := quoted(s)
	if !ok {
		return parse.Malformed
	}
	if rest == " password" {
		e.Kind = event.CredentialChange
		return setUser(e, b, u, "password_change")
	}
	rest = strings.TrimPrefix(rest, " ")
	i := strings.Index(rest, " from ")
	if i < 0 {
		return parse.Unsupported
	}
	var op string
	switch rest[:i] {
	case "UID":
		op = "uid_change"
	case "GID":
		op = "gid_change"
	case "home":
		op = "home_change"
	case "shell":
		op = "shell_change"
	case "expiration":
		op = "expiry_change"
	case "inactive":
		op = "inactive_change"
	default:
		return parse.Unsupported
	}
	old, r, ok := quoted(rest[i+len(" from "):])
	if !ok || !strings.HasPrefix(r, " to ") {
		return parse.Malformed
	}
	nw, r, ok := quoted(r[len(" to "):])
	if !ok || r != "" {
		return parse.Malformed
	}
	if res := setUser(e, b, u, op); res != parse.Parsed {
		return res
	}
	b.add("old", old)
	b.add("new", nw)
	if (op == "uid_change" || op == "gid_change") && isZero(nw) {
		b.add("privileged", "true")
	}
	return parse.Parsed
}
