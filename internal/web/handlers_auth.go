package web

// Adapted from Queue Goblin internal/server (loginPost, logoutPost,
// passwordPost).

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/UnixDaemon12/security-goblin/internal/auth"
	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// maxStrikes is how many wrong re-authentications end a session.
const maxStrikes = 3

func (s *Server) healthz(w http.ResponseWriter, r *http.Request, _ *Ctx) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}

// audit writes an audit entry. It never holds a password or token. A store
// failure is logged; the action has already happened (best effort).
func (s *Server) audit(r *http.Request, actor string, addr netip.Addr, action, target, detail string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	a := ""
	if addr.IsValid() {
		a = addr.String()
	}
	if err := s.st.Audit(ctx, store.AuditEntry{At: s.now(), Actor: actor, Addr: a, Action: action, Target: target, Detail: detail}); err != nil {
		s.log.Error("writing an audit entry failed", "action", action)
	}
}

// auditAnon writes an audit row that a client who has not signed in caused
// (a throttle block), through the anonymous-audit limiter: the first row
// per address key per window while the window's budget lasts, the rest
// counted into one summary row per window (RC-STORE-1). Audit rows are
// never deleted, so these must not grow without bound.
func (s *Server) auditAnon(r *http.Request, addr netip.Addr, action, target, detail string) {
	write, summary := s.anonAudit.Allow(addr)
	if summary > 0 {
		s.auditSuppressed(summary)
	}
	if write {
		s.audit(r, "anonymous", addr, action, target, detail)
	}
}

// flushAnonAudit writes the summary row for a window that ended with
// suppressed rows and no request since.
func (s *Server) flushAnonAudit() {
	if n := s.anonAudit.Flush(); n > 0 {
		s.auditSuppressed(n)
	}
}

// drainAnonAudit writes, at a clean shutdown and before the store closes,
// one summary row for the rows the limiter suppressed and has not reported
// yet, including those of the window still running (nothing if none).
func (s *Server) drainAnonAudit() {
	if n := s.anonAudit.Drain(); n > 0 {
		s.auditSuppressed(n)
	}
}

// auditSuppressed writes the one summary row for n suppressed rows.
func (s *Server) auditSuppressed(n int) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.st.Audit(ctx, store.AuditEntry{At: s.now(), Actor: "system", Action: "audit.suppressed",
		Target: "anonymous", Detail: "rows=" + strconv.Itoa(n)}); err != nil {
		s.log.Error("writing an audit entry failed", "action", "audit.suppressed")
	}
}

// auditName makes an attempted (untrusted) user name safe for the audit log:
// control and bidi characters become '?', and it is cut to 64 bytes.
func auditName(name string) string {
	n := event.SanitizeText(name)
	for len(n) > 64 {
		_, size := utf8.DecodeLastRuneInString(n)
		n = n[:len(n)-size]
	}
	if n == "" {
		return "(empty)"
	}
	return n
}

// sessionEnded drops per-session state and audits expiry.
func (s *Server) sessionEnded(sess auth.Session, why auth.EndReason) {
	s.strikeMu.Lock()
	delete(s.strikes, sess.ID)
	s.strikeMu.Unlock()
	switch why {
	case auth.EndIdle, auth.EndAbsolute, auth.EndEvicted, auth.EndStrike:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.st.Audit(ctx, store.AuditEntry{At: s.now(), Actor: sess.User, Action: "session.expired", Target: sess.User, Detail: why.String()}); err != nil {
			s.log.Error("writing an audit entry failed", "action", "session.expired")
		}
	}
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request, _ *Ctx) {
	switch open, err := s.setupOpen(r.Context()); {
	case err != nil:
		s.message(w, r, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	case open:
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if _, _, ok := s.currentSession(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.loginForm(w, r, http.StatusOK, "")
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request, status int, msg string) {
	p := s.newPage(r, nil, "Sign in")
	p.CSRF = s.formToken(w, r)
	p.Error = msg
	if msg == "" && !s.sessionsAllowed(r) {
		p.Error = msgHTTPS
	}
	s.render(w, r, status, "login", p)
}

const (
	msgWrongLogin   = "Wrong user name or password."
	msgSessionsFull = "Too many sessions are open. Try again later, or ask an admin to sign some out."
)

// loginPost signs a user in. The guard checked origin, transport and the
// form token. The attempt counts against the throttle before the slow hash
// check; unknown and disabled users cost the same work as real ones.
func (s *Server) loginPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	if open, err := s.setupOpen(r.Context()); err != nil {
		s.message(w, r, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	} else if open {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	name, _ := single(c.Form, "name")
	pw, _ := single(c.Form, "password")
	// Failures count per address and per attempted account; a success
	// refunds only failures against the account that signed in.
	target := ""
	if validUserName(name) {
		target = name
	}
	if ok, wait, first := s.throttle.BeginFor(c.Addr, target); !ok {
		if first {
			s.auditAnon(r, c.Addr, "throttle.block", "login", "")
		}
		retryAfter(w, wait)
		s.loginForm(w, r, http.StatusTooManyRequests, "Too many failed attempts. Try again later.")
		return
	}
	fail := func() {
		s.audit(r, "anonymous", c.Addr, "login.fail", auditName(name), "bad_credentials")
		s.log.Warn("failed sign-in", "addr", c.Addr.String())
		s.loginForm(w, r, http.StatusUnauthorized, msgWrongLogin)
	}
	if !validUserName(name) {
		auth.DummyVerify(pw)
		fail()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	u, err := s.st.GetUser(ctx, name)
	switch {
	case errors.Is(err, store.ErrNotFound):
		auth.DummyVerify(pw)
		fail()
		return
	case err != nil:
		s.throttle.RefundFor(c.Addr, target)
		s.message(w, r, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	if u.Disabled {
		auth.DummyVerify(pw)
		fail()
		return
	}
	if !auth.VerifyPassword(u.PassHash, pw) {
		fail()
		return
	}
	// Create the session only if the password just checked is still the
	// user's and the user is still enabled: a change that finished during
	// the check has already ended that user's sessions.
	// A fresh deadline: the password check above is slow by design.
	cctx, ccancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer ccancel()
	s.userMu.Lock()
	cur, err := s.st.GetUser(cctx, name)
	if err != nil || cur.PassHash != u.PassHash || cur.Disabled {
		s.userMu.Unlock()
		fail()
		return
	}
	if old, err := r.Cookie(s.sessionCookieName(r)); err == nil {
		s.sessions.Delete(old.Value) // no session fixation
	}
	tok, _, err := s.sessions.Create(cur.Name, string(cur.Role))
	s.userMu.Unlock()
	s.throttle.SucceedFor(c.Addr, cur.Name)
	if err != nil {
		s.audit(r, cur.Name, c.Addr, "login.refused", cur.Name, "sessions_full")
		s.loginForm(w, r, http.StatusServiceUnavailable, msgSessionsFull)
		return
	}
	s.setSessionCookie(w, r, tok)
	s.audit(r, cur.Name, c.Addr, "login.ok", cur.Name, "")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logoutPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	s.sessions.Delete(*c.cookie)
	s.clearSessionCookie(w, r)
	s.audit(r, c.Session.User, c.Addr, "logout", c.Session.User, "")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	p := s.newPage(r, c, "Account")
	p.Nav = "account"
	if r.URL.Query().Get("changed") == "1" {
		p.Notice = "Your password was changed. Other browsers were signed out."
	}
	s.render(w, r, http.StatusOK, "account", p)
}

// reauthResult is the outcome of a current-password check.
type reauthResult uint8

const (
	reauthOK reauthResult = iota
	reauthWrong
	reauthEnded
	reauthLimited
	reauthUnavailable
)

// reauth checks the acting user's current password from the form field
// "current_password". It counts against the sign-in throttle (for the
// session's account); every wrong answer is audited as reauth.fail, and
// three in one session end it (audited as session.expired/strike).
func (s *Server) reauth(r *http.Request, c *Ctx) reauthResult {
	pw, _ := single(c.Form, "current_password")
	if ok, _, first := s.throttle.BeginFor(c.Addr, c.Session.User); !ok {
		if first {
			s.audit(r, c.Session.User, c.Addr, "throttle.block", "reauth", "")
		}
		return reauthLimited
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	u, err := s.st.GetUser(ctx, c.Session.User)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.throttle.RefundFor(c.Addr, c.Session.User)
		return reauthUnavailable
	}
	if err == nil && !u.Disabled && auth.VerifyPassword(u.PassHash, pw) {
		s.throttle.SucceedFor(c.Addr, c.Session.User)
		s.strikeMu.Lock()
		delete(s.strikes, c.Session.ID)
		s.strikeMu.Unlock()
		return reauthOK
	}
	if err != nil {
		auth.DummyVerify(pw)
	}
	s.audit(r, c.Session.User, c.Addr, "reauth.fail", r.URL.Path, "bad_password")
	s.strikeMu.Lock()
	s.strikes[c.Session.ID]++
	n := s.strikes[c.Session.ID]
	s.strikeMu.Unlock()
	if n >= maxStrikes {
		s.sessions.End(c.Session.ID, auth.EndStrike)
		return reauthEnded
	}
	return reauthWrong
}

// reauthAnswered handles every result but reauthOK, rendering via fail, and
// reports whether the caller may go on.
func (s *Server) reauthAnswered(w http.ResponseWriter, r *http.Request, res reauthResult, fail func(int, string)) bool {
	switch res {
	case reauthOK:
		return true
	case reauthEnded:
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	case reauthLimited:
		fail(http.StatusTooManyRequests, "Too many failed attempts. Try again later.")
	case reauthUnavailable:
		fail(http.StatusServiceUnavailable, msgStore)
	default:
		fail(http.StatusForbidden, "Your current password is not right. Three wrong tries end the session.")
	}
	return false
}

// passwordPost changes the signed-in user's own password: the current
// password, then the new one twice. Every session of the user ends and this
// browser gets a fresh one.
func (s *Server) passwordPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	fail := func(status int, msg string) {
		p := s.newPage(r, c, "Account")
		p.Nav, p.Error = "account", msg
		s.render(w, r, status, "account", p)
	}
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	newPW, ok1 := single(c.Form, "new_password")
	confirm, ok2 := single(c.Form, "confirm")
	if !ok1 || !ok2 || newPW != confirm {
		fail(http.StatusBadRequest, "The two new passwords do not match.")
		return
	}
	hash, err := auth.HashPassword(newPW, c.Session.User)
	if err != nil {
		fail(http.StatusBadRequest, strengthMessage(err))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	s.userMu.Lock()
	// The acting session must still be live and its user still enabled: a
	// disable that landed during the slow checks above ended the session,
	// and a disabled user never gets a new password or a new session.
	u, res, why := s.liveActorLocked(ctx, c)
	if res != actorLive {
		s.userMu.Unlock()
		s.actorRefused(w, r, c, res, why, fail)
		return
	}
	u.PassHash, u.PasswordSet = hash, s.now()
	err = s.st.UpdateUser(ctx, u)
	if err != nil {
		s.userMu.Unlock()
		fail(http.StatusServiceUnavailable, "Security Goblin could not save the password.")
		return
	}
	s.sessions.DeleteForUser(u.Name)
	tok, _, err := s.sessions.Create(u.Name, string(u.Role))
	s.userMu.Unlock()
	s.audit(r, u.Name, c.Addr, "password.change", u.Name, "self")
	if err != nil {
		// The password changed and every session of the user ended; no
		// room for a new one: sign in again later.
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.setSessionCookie(w, r, tok)
	http.Redirect(w, r, "/account?changed=1", http.StatusSeeOther)
}

// actorResult is the outcome of the pre-commit check of the acting user.
type actorResult uint8

const (
	actorLive actorResult = iota
	actorGone
	actorUnavailable
)

// liveActorLocked re-checks, right before a change commits, that the
// acting session is still live and that its user still exists, is enabled
// and has the role the route needs. The caller holds userMu: every user
// change (disable, role, delete, password reset) and the session ends that
// go with it run under userMu, so none can land between this check and the
// caller's commit. The re-authentication before it is slow by design, and
// a user disabled while it ran must not get the change through (RC-AUTH-1).
func (s *Server) liveActorLocked(ctx context.Context, c *Ctx) (store.User, actorResult, string) {
	if c.Session == nil || c.cookie == nil {
		return store.User{}, actorGone, "no_session"
	}
	if cur, ok := s.sessions.Get(*c.cookie); !ok || cur.ID != c.Session.ID {
		return store.User{}, actorGone, "session_ended"
	}
	u, err := s.st.GetUser(ctx, c.Session.User)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return store.User{}, actorGone, "user_missing"
	case err != nil:
		return store.User{}, actorUnavailable, ""
	case u.Disabled:
		return store.User{}, actorGone, "user_disabled"
	case c.access == Admin && u.Role != store.RoleAdmin:
		return store.User{}, actorGone, "role_changed"
	case string(u.Role) != c.Session.Role:
		// A role change ends the user's sessions; a session whose role is
		// not the stored one is stale, whatever the route needs.
		return store.User{}, actorGone, "role_changed"
	}
	return u, actorLive, ""
}

// actorRefused answers a request whose actor failed liveActorLocked. The
// caller has released userMu. A gone actor's session (if any is left) is
// ended, the refusal is audited, and the browser goes to sign-in.
func (s *Server) actorRefused(w http.ResponseWriter, r *http.Request, c *Ctx, res actorResult, why string, fail func(int, string)) {
	if res == actorUnavailable {
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	if c.cookie != nil {
		s.sessions.Delete(*c.cookie)
	}
	user := ""
	if c.Session != nil {
		user = c.Session.User
	}
	s.audit(r, user, c.Addr, "change.refused", r.URL.Path, why)
	s.clearSessionCookie(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// holdActor takes userMu and re-checks the acting user (liveActorLocked).
// On success the caller makes its change and then calls release (which is
// safe to call again, so it may also be deferred for early returns). On
// failure the response is written and ok is false.
func (s *Server) holdActor(w http.ResponseWriter, r *http.Request, c *Ctx, fail func(int, string)) (release func(), ok bool) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	s.userMu.Lock()
	_, res, why := s.liveActorLocked(ctx, c)
	if res != actorLive {
		s.userMu.Unlock()
		s.actorRefused(w, r, c, res, why, fail)
		return func() {}, false
	}
	held := true
	return func() {
		if held {
			held = false
			s.userMu.Unlock()
		}
	}, true
}
