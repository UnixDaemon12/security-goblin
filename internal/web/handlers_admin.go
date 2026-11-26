package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/UnixDaemon12/security-goblin/internal/auth"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

const msgLastAdmin = "Security Goblin needs at least one enabled admin. Make another user an admin first."

// ---- users ----

type userRow struct {
	Name        string
	Role        string
	Disabled    bool
	Created     string
	PasswordSet string
	Self        bool
}

func (s *Server) usersView(w http.ResponseWriter, r *http.Request, c *Ctx, status int, errMsg, notice string) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	users, err := s.st.ListUsers(ctx)
	if err != nil {
		s.message(w, r, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	rows := make([]userRow, 0, len(users))
	for _, u := range users {
		rows = append(rows, userRow{Name: u.Name, Role: string(u.Role), Disabled: u.Disabled,
			Created: fmtTime(u.Created), PasswordSet: fmtTime(u.PasswordSet), Self: u.Name == c.Session.User})
	}
	p := s.newPage(r, c, "Users")
	p.Nav, p.Error, p.Notice, p.Data = "users", errMsg, notice, rows
	s.render(w, r, status, "users", p)
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	s.usersView(w, r, c, http.StatusOK, "", "")
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// userAction runs the shared part of every user change: re-authentication,
// the target user's name, then fn under userMu. fn returns an error message
// for the page ("" on success), the audit action/detail and whether a
// failed write may have committed.
func (s *Server) userAction(w http.ResponseWriter, r *http.Request, c *Ctx,
	fn func(ctx context.Context, target store.User, users []store.User) (status int, msg, action, detail string, uncertain bool)) {
	fail := func(status int, msg string) { s.usersView(w, r, c, status, msg, "") }
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	name, ok := single(c.Form, "name")
	if !ok || !validUserName(name) {
		fail(http.StatusBadRequest, "Choose a user.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	s.userMu.Lock()
	if _, res, why := s.liveActorLocked(ctx, c); res != actorLive {
		s.userMu.Unlock()
		s.actorRefused(w, r, c, res, why, fail)
		return
	}
	users, err := s.st.ListUsers(ctx)
	if err != nil {
		s.userMu.Unlock()
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	i := slices.IndexFunc(users, func(u store.User) bool { return u.Name == name })
	if i < 0 {
		s.userMu.Unlock()
		fail(http.StatusNotFound, "There is no such user.")
		return
	}
	status, msg, action, detail, uncertain := fn(ctx, users[i], users)
	if msg != "" {
		if uncertain {
			s.sessions.DeleteForUser(name)
		}
		s.userMu.Unlock()
		fail(status, msg)
		return
	}
	s.sessions.DeleteForUser(name)
	s.userMu.Unlock()
	s.audit(r, c.Session.User, c.Addr, action, name, detail)
	if name == c.Session.User && action != "user.enable" {
		// The acting admin's own sessions just ended.
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func enabledAdmins(users []store.User) int {
	n := 0
	for _, u := range users {
		if u.Role == store.RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}

// leavesNoAdmin reports whether changing target to role/disabled would leave
// no enabled admin.
func leavesNoAdmin(users []store.User, target store.User, role store.Role, disabled bool) bool {
	wasAdmin := target.Role == store.RoleAdmin && !target.Disabled
	isAdmin := role == store.RoleAdmin && !disabled
	return wasAdmin && !isAdmin && enabledAdmins(users) <= 1
}

func (s *Server) updateErr(err error) (int, string, bool) {
	switch {
	case err == nil:
		return 0, "", false
	case errors.Is(err, store.ErrConflict):
		return http.StatusConflict, msgLastAdmin, false
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, "There is no such user.", false
	}
	return http.StatusServiceUnavailable, msgStore, errors.Is(err, store.ErrUncertain)
}

func parseRole(v string) (store.Role, bool) {
	switch store.Role(v) {
	case store.RoleAdmin, store.RoleViewer:
		return store.Role(v), true
	}
	return "", false
}

func (s *Server) userCreatePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	fail := func(status int, msg string) { s.usersView(w, r, c, status, msg, "") }
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	name, ok := single(c.Form, "name")
	if !ok || !validUserName(name) {
		fail(http.StatusBadRequest, "Choose a user name of 1 to 64 lower-case letters, digits, dots, dashes or underscores.")
		return
	}
	roleText, _ := single(c.Form, "role")
	role, ok := parseRole(roleText)
	if !ok {
		fail(http.StatusBadRequest, "Choose admin or viewer.")
		return
	}
	pw, ok1 := single(c.Form, "password")
	confirm, ok2 := single(c.Form, "confirm")
	if !ok1 || !ok2 || pw != confirm {
		fail(http.StatusBadRequest, "The two passwords do not match.")
		return
	}
	hash, err := auth.HashPassword(pw, name)
	if err != nil {
		fail(http.StatusBadRequest, strengthMessage(err))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	s.userMu.Lock()
	if _, res, why := s.liveActorLocked(ctx, c); res != actorLive {
		s.userMu.Unlock()
		s.actorRefused(w, r, c, res, why, fail)
		return
	}
	_, err = s.st.CreateUser(ctx, store.User{Name: name, Role: role, PassHash: hash})
	s.userMu.Unlock()
	switch {
	case errors.Is(err, store.ErrConflict):
		fail(http.StatusConflict, "That user name is taken.")
		return
	case err != nil:
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "user.create", name, string(role))
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (s *Server) userDisablePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	s.userAction(w, r, c, func(ctx context.Context, t store.User, users []store.User) (int, string, string, string, bool) {
		if leavesNoAdmin(users, t, t.Role, true) {
			return http.StatusConflict, msgLastAdmin, "", "", false
		}
		t.Disabled = true
		st, msg, uncertain := s.updateErr(s.st.UpdateUser(ctx, t))
		return st, msg, "user.disable", "", uncertain
	})
}

func (s *Server) userEnablePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	s.userAction(w, r, c, func(ctx context.Context, t store.User, _ []store.User) (int, string, string, string, bool) {
		t.Disabled = false
		st, msg, uncertain := s.updateErr(s.st.UpdateUser(ctx, t))
		return st, msg, "user.enable", "", uncertain
	})
}

func (s *Server) userRolePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	roleText, _ := single(c.Form, "role")
	s.userAction(w, r, c, func(ctx context.Context, t store.User, users []store.User) (int, string, string, string, bool) {
		role, ok := parseRole(roleText)
		if !ok {
			return http.StatusBadRequest, "Choose admin or viewer.", "", "", false
		}
		if leavesNoAdmin(users, t, role, t.Disabled) {
			return http.StatusConflict, msgLastAdmin, "", "", false
		}
		t.Role = role
		st, msg, uncertain := s.updateErr(s.st.UpdateUser(ctx, t))
		return st, msg, "user.role", string(role), uncertain
	})
}

// userPasswordPost resets another user's password. The new hash is made
// before userAction starts its store deadline and takes userMu, so the slow
// PBKDF2 work never holds the lock or eats the store timeout.
func (s *Server) userPasswordPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	pw, ok1 := single(c.Form, "password")
	confirm, ok2 := single(c.Form, "confirm")
	name, _ := single(c.Form, "name")
	var hash string
	var hashErr error
	if ok1 && ok2 && pw == confirm {
		hash, hashErr = auth.HashPassword(pw, name)
	}
	s.userAction(w, r, c, func(ctx context.Context, t store.User, _ []store.User) (int, string, string, string, bool) {
		if !ok1 || !ok2 || pw != confirm {
			return http.StatusBadRequest, "The two passwords do not match.", "", "", false
		}
		if hashErr != nil {
			return http.StatusBadRequest, strengthMessage(hashErr), "", "", false
		}
		t.PassHash, t.PasswordSet = hash, s.now()
		st, msg, uncertain := s.updateErr(s.st.UpdateUser(ctx, t))
		return st, msg, "password.change", "reset_by_admin", uncertain
	})
}

func (s *Server) userDeletePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	s.userAction(w, r, c, func(ctx context.Context, t store.User, users []store.User) (int, string, string, string, bool) {
		if t.Role == store.RoleAdmin && !t.Disabled && enabledAdmins(users) <= 1 {
			return http.StatusConflict, msgLastAdmin, "", "", false
		}
		st, msg, uncertain := s.updateErr(s.st.DeleteUser(ctx, t.Name))
		return st, msg, "user.delete", "", uncertain
	})
}

// ---- API tokens ----

type tokenRow struct {
	ID       int64
	Name     string
	Scopes   []string
	Created  string
	LastUsed string
	Expires  string
	Revoked  bool
	Expired  bool
}

type tokensData struct {
	Tokens    []tokenRow
	AllScopes []string
	Plaintext string // only on the page that created it
	NewName   string
}

var allScopes = []store.Scope{store.ScopeReadIncidents, store.ScopeReadCoverage, store.ScopeReadEvents}

func (s *Server) tokensView(w http.ResponseWriter, r *http.Request, c *Ctx, status int, errMsg string, created *tokensData) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	toks, err := s.st.ListTokens(ctx)
	if err != nil {
		s.message(w, r, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	d := tokensData{}
	if created != nil {
		d = *created
	}
	now := s.now()
	for _, t := range toks {
		row := tokenRow{ID: t.ID, Name: t.Name, Created: fmtTime(t.Created), LastUsed: fmtTime(t.LastUsed), Revoked: t.Revoked,
			Expired: !t.Expires.IsZero() && !now.Before(t.Expires)}
		row.Expires = "never"
		if !t.Expires.IsZero() {
			row.Expires = fmtTime(t.Expires)
		}
		for _, sc := range t.Scopes {
			row.Scopes = append(row.Scopes, string(sc))
		}
		d.Tokens = append(d.Tokens, row)
	}
	for _, sc := range allScopes {
		d.AllScopes = append(d.AllScopes, string(sc))
	}
	p := s.newPage(r, c, "API tokens")
	p.Nav, p.Error, p.Data = "tokens", errMsg, d
	s.render(w, r, status, "tokens", p)
}

func (s *Server) tokensPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	s.tokensView(w, r, c, http.StatusOK, "", nil)
}

func validTokenName(n string) bool {
	if len(n) < 1 || len(n) > 64 || !utf8.ValidString(n) {
		return false
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return true
}

// tokenCreatePost creates an API token and shows its plaintext once, on this
// response only (Cache-Control: no-store is set on every response).
func (s *Server) tokenCreatePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	fail := func(status int, msg string) { s.tokensView(w, r, c, status, msg, nil) }
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	name, ok := single(c.Form, "name")
	if !ok || !validTokenName(name) {
		fail(http.StatusBadRequest, "Name the token (1 to 64 characters).")
		return
	}
	var scopes []store.Scope
	for _, v := range c.Form["scope"] {
		sc := store.Scope(v)
		if !slices.Contains(allScopes, sc) {
			fail(http.StatusBadRequest, "Choose scopes from the list.")
			return
		}
		if !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	if len(scopes) == 0 {
		fail(http.StatusBadRequest, "Choose at least one scope.")
		return
	}
	days := 0
	if v, ok := single(c.Form, "expires_days"); ok && v != "" && v != "0" {
		n, err := strconv.Atoi(v)
		if err != nil || !slices.Contains([]int{7, 30, 90, 365}, n) {
			fail(http.StatusBadRequest, "Choose an expiry from the list.")
			return
		}
		days = n
	}
	plaintext, hash := NewAPIToken()
	t := store.APIToken{Name: name, Hash: hash[:], Scopes: scopes}
	if days > 0 {
		t.Expires = s.now().Add(time.Duration(days) * 24 * time.Hour)
	}
	release, ok := s.holdActor(w, r, c, fail)
	if !ok {
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	created, err := s.st.CreateToken(ctx, t)
	release()
	if err != nil {
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	detail := ""
	for i, sc := range scopes {
		if i > 0 {
			detail += ","
		}
		detail += string(sc)
	}
	s.audit(r, c.Session.User, c.Addr, "token.create", created.Name+"#"+strconv.FormatInt(created.ID, 10), detail)
	s.tokensView(w, r, c, http.StatusOK, "", &tokensData{Plaintext: plaintext, NewName: created.Name})
}

func (s *Server) tokenRevokePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	fail := func(status int, msg string) { s.tokensView(w, r, c, status, msg, nil) }
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	v, _ := single(c.Form, "id")
	id, ok := ParseID(v)
	if !ok {
		fail(http.StatusBadRequest, "Choose a token.")
		return
	}
	release, ok := s.holdActor(w, r, c, fail)
	if !ok {
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	err := s.st.RevokeToken(ctx, id)
	release()
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(http.StatusNotFound, "There is no such token.")
		return
	case err != nil:
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "token.revoke", "#"+strconv.FormatInt(id, 10), "")
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

// ---- audit log ----

type auditData struct {
	Entries []store.AuditEntry
	Action  string
	Older   int64 // 0 = no older page
}

const auditPageSize = 50

// validAction is the store's audit action set: 1 to 64 bytes of a-z, 0-9,
// '.', '_' and '-' (suite actions such as suite.needs-you use '-').
func validAction(a string) bool {
	if len(a) < 1 || len(a) > 64 {
		return false
	}
	for i := 0; i < len(a); i++ {
		c := a[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	q := r.URL.Query()
	f := store.AuditFilter{Limit: auditPageSize + 1}
	if vs := q["before"]; len(vs) > 0 {
		id, ok := ParseID(vs[0])
		if len(vs) != 1 || !ok {
			s.message(w, r, http.StatusBadRequest, "Audit log", "That page does not exist.")
			return
		}
		f.Before = id
	}
	if vs := q["action"]; len(vs) > 0 && vs[0] != "" {
		if len(vs) != 1 || !validAction(vs[0]) {
			s.message(w, r, http.StatusBadRequest, "Audit log", "That filter is not valid.")
			return
		}
		f.Action = vs[0]
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	entries, err := s.st.ListAudit(ctx, f)
	if err != nil {
		s.message(w, r, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	d := auditData{Action: f.Action}
	if len(entries) > auditPageSize {
		entries = entries[:auditPageSize]
		d.Older = entries[len(entries)-1].ID
	}
	d.Entries = entries
	p := s.newPage(r, c, "Audit log")
	p.Nav, p.Data = "audit", d
	s.render(w, r, http.StatusOK, "audit", p)
}
