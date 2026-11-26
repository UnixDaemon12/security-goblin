package web

// Adapted from Queue Goblin internal/server (guard, secureHeaders, proxy
// and origin logic, cookies).

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/auth"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Cookie names. Over HTTPS the __Host- prefix (Secure, Path=/, no Domain)
// keeps a sibling host or a plain-HTTP page from planting one; the plain
// names are never read there.
const (
	cookieSession       = "sg_session"
	cookieSessionSecure = "__Host-sg_session"
	cookieForm          = "sg_form"
	cookieFormSecure    = "__Host-sg_form"
	formTokenBytes      = 24
)

var formTokenLen = len(auth.Token(formTokenBytes))

// Fixed refusal texts. None says whether a credential was close, or echoes
// request data.
const (
	msgSignIn     = "sign in first"
	msgForbidden  = "not allowed"
	msgCSRF       = "the form expired or came from another site; reload the page and try again"
	msgSetup      = "Security Goblin is not set up yet; open /setup"
	msgHTTPS      = "Security Goblin accepts sign-ins only over HTTPS, from this machine on a loopback listener, or with AEGIS_ALLOW_HTTP=1 on a trusted network."
	msgTokenHTTPS = "Security Goblin accepts tokens only over HTTPS, from this machine on a loopback listener, or with AEGIS_ALLOW_HTTP=1 on a trusted network."
	msgStore      = "the database is not answering; try again shortly"
	msgBadToken   = "invalid or expired token"
	msgTokenScope = "this token's scope does not include this route"
	msgTooMany    = "too many requests; try again later"
)

// guard wraps a route in its access check, so no handler checks access
// itself.
//
// Every credential follows one transport rule (sessionsAllowed): HTTPS
// (direct or through a trusted proxy that says https), a loopback request on
// a loopback listener, or AEGIS_ALLOW_HTTP=1. That covers session cookies,
// API bearer tokens and the HTTP ingest's source tokens; a token sent over
// plain HTTP from another address is refused before it is looked up (it
// has already crossed the network in clear text, so rotate it).
//
// Not guaranteed: syslog over UDP and plain TCP carry no credential and no
// confidentiality at all; use syslog-tls where the path is not trusted.
func (s *Server) guard(e *entry) http.HandlerFunc {
	checked := e.Method != http.MethodGet
	switch e.Access {
	case Public:
		if e.selfAuth {
			// The single pinned exception (selfAuthPatterns): a machine
			// endpoint whose handler authenticates every request with its
			// own bearer token. No cookie is read and no form is parsed
			// here, so a browser's ambient credentials grant nothing.
			return func(w http.ResponseWriter, r *http.Request) {
				if !s.sessionsAllowed(r) {
					s.refuse(w, r, http.StatusForbidden, msgTokenHTTPS)
					return
				}
				addr := s.clientAddr(r)
				if e.tokens != nil && !e.tokens.Authenticated(r) {
					// A bad token counts against the address (kept, never
					// refunded); over the limit the request gets 429 and
					// the handler does not run. Valid tokens skip this.
					if ok, wait, first := s.ingFails.Begin(addr); !ok {
						if first {
							s.auditAnon(r, addr, "throttle.block", "ingest", "bad_tokens")
						}
						e.tokens.CountUnauthenticated()
						retryAfter(w, wait)
						ingestTooMany(w)
						return
					}
				}
				e.Handle(w, r, &Ctx{Addr: addr})
			}
		}
		return func(w http.ResponseWriter, r *http.Request) {
			c := &Ctx{Addr: s.clientAddr(r), ID: ctxID(r)}
			if checked {
				if !s.sameOrigin(r) {
					s.refuse(w, r, http.StatusForbidden, msgCSRF)
					return
				}
				if !s.sessionsAllowed(r) {
					s.refuse(w, r, http.StatusForbidden, msgHTTPS)
					return
				}
				form, status := s.readForm(r)
				if status != 0 {
					s.refuse(w, r, status, formError(status))
					return
				}
				c.Form = form
				if !s.formTokenOK(r, form) {
					s.refuse(w, r, http.StatusForbidden, msgCSRF)
					return
				}
			}
			e.Handle(w, r, c)
		}
	case Viewer, Admin:
		return func(w http.ResponseWriter, r *http.Request) {
			if checked && !s.sameOrigin(r) {
				s.refuse(w, r, http.StatusForbidden, msgCSRF)
				return
			}
			switch open, err := s.setupOpen(r.Context()); {
			case err != nil:
				s.refuse(w, r, http.StatusServiceUnavailable, msgStore)
				return
			case open:
				if checked {
					s.refuse(w, r, http.StatusForbidden, msgSetup)
				} else {
					http.Redirect(w, r, "/setup", http.StatusSeeOther)
				}
				return
			}
			sess, cookie, ok := s.currentSession(r)
			if !ok {
				if checked {
					s.refuse(w, r, http.StatusUnauthorized, msgSignIn)
				} else {
					http.Redirect(w, r, "/login", http.StatusSeeOther)
				}
				return
			}
			if e.Access == Admin && sess.Role != string(store.RoleAdmin) {
				s.refuse(w, r, http.StatusForbidden, msgForbidden)
				return
			}
			c := &Ctx{Session: &sess, Addr: s.clientAddr(r), ID: ctxID(r), cookie: &cookie, access: e.Access}
			if checked {
				form, status := s.readForm(r)
				if status != 0 {
					s.refuse(w, r, status, formError(status))
					return
				}
				c.Form = form
				tok := r.Header.Get("X-CSRF-Token")
				if tok == "" {
					tok, _ = single(form, "csrf")
				}
				if tok == "" || !auth.Equal(tok, sess.CSRF) {
					s.refuse(w, r, http.StatusForbidden, msgCSRF)
					return
				}
			}
			e.Handle(w, r, c)
		}
	case Token:
		need := e.Scope
		return func(w http.ResponseWriter, r *http.Request) {
			if !s.sessionsAllowed(r) {
				s.refuse(w, r, http.StatusForbidden, msgTokenHTTPS)
				return
			}
			c := &Ctx{Addr: s.clientAddr(r), ID: ctxID(r)}
			tok, ok := s.bearer(w, r, c.Addr, need)
			if !ok {
				return
			}
			c.Token = &tok
			e.Handle(w, r, c)
		}
	}
	panic("web: route has no access level") // checkPattern refuses this first
}

func ctxID(r *http.Request) int64 {
	id, _ := r.Context().Value(idKey{}).(int64)
	return id
}

// refuse answers a refused request: a short plain text with a fixed message.
func (s *Server) refuse(w http.ResponseWriter, _ *http.Request, status int, msg string) {
	plain(w, status, msg)
}

func formError(status int) string {
	switch status {
	case http.StatusRequestEntityTooLarge:
		return "the form is too large"
	case http.StatusUnsupportedMediaType:
		return "forms must be sent as application/x-www-form-urlencoded"
	}
	return "the form could not be read"
}

// readForm reads the bounded urlencoded body once; status is 0 on success.
func (s *Server) readForm(r *http.Request) (map[string][]string, int) {
	vals, err := ReadForm(r)
	switch {
	case err == nil:
		return vals, 0
	case errors.Is(err, ErrFormTooLarge):
		return nil, http.StatusRequestEntityTooLarge
	case errors.Is(err, ErrFormType):
		return nil, http.StatusUnsupportedMediaType
	}
	return nil, http.StatusBadRequest
}

// setupOpen reports whether no user exists yet. Once a user exists it never
// asks the store again (the last enabled admin cannot be deleted).
func (s *Server) setupOpen(ctx context.Context) (bool, error) {
	if s.ready.Load() {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	n, err := s.st.UserCount(ctx)
	if err != nil {
		return false, err
	}
	if n > 0 {
		s.ready.Store(true)
		return false, nil
	}
	return true, nil
}

// ---- sessions and cookies ----

func (s *Server) sessionCookieName(r *http.Request) string {
	if s.secureScheme(r) {
		return cookieSessionSecure
	}
	return cookieSession
}

func (s *Server) formCookieName(r *http.Request) string {
	if s.secureScheme(r) {
		return cookieFormSecure
	}
	return cookieForm
}

// currentSession returns the live session for the request's cookie when
// sessions are allowed on this transport.
func (s *Server) currentSession(r *http.Request) (auth.Session, string, bool) {
	if !s.sessionsAllowed(r) {
		return auth.Session{}, "", false
	}
	c, err := r.Cookie(s.sessionCookieName(r))
	if err != nil {
		return auth.Session{}, "", false
	}
	sess, ok := s.sessions.Get(c.Value)
	return sess, c.Value, ok
}

// setSessionCookie sets the session cookie: HttpOnly, SameSite=Strict, no
// Max-Age (a browser session cookie), Secure with the __Host- prefix over
// HTTPS. Over plain HTTP (loopback or AEGIS_ALLOW_HTTP) a Secure cookie would
// never come back, so Secure follows the scheme on purpose.
func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: s.sessionCookieName(r), Value: token, Path: "/",
		HttpOnly: true, Secure: s.secureScheme(r), SameSite: http.SameSiteStrictMode})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: s.sessionCookieName(r), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.secureScheme(r), SameSite: http.SameSiteStrictMode})
}

// formToken returns this browser's pre-session form token, setting the
// short-lived cookie when there is none. Sign-in and setup forms carry it in
// their "csrf" field.
func (s *Server) formToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(s.formCookieName(r)); err == nil && len(c.Value) == formTokenLen && validTokenChars(c.Value) {
		return c.Value
	}
	tok := auth.Token(formTokenBytes)
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: s.formCookieName(r), Value: tok, Path: "/", MaxAge: 900,
		HttpOnly: true, Secure: s.secureScheme(r), SameSite: http.SameSiteStrictMode})
	return tok
}

// formTokenOK checks the form token (field "csrf" or X-CSRF-Token) against
// the form cookie. Only a value of a real token's length counts.
func (s *Server) formTokenOK(r *http.Request, form map[string][]string) bool {
	c, err := r.Cookie(s.formCookieName(r))
	if err != nil || len(c.Value) != formTokenLen {
		return false
	}
	tok := r.Header.Get("X-CSRF-Token")
	if tok == "" {
		tok, _ = single(form, "csrf")
	}
	return auth.Equal(c.Value, tok)
}

func validTokenChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// ---- transport, proxies, origin ----

// sessionsAllowed: HTTPS (direct or via a trusted proxy), AEGIS_ALLOW_HTTP,
// or a loopback request on a loopback listener. It is the transport rule
// for every credential: sessions, API tokens and ingest tokens.
func (s *Server) sessionsAllowed(r *http.Request) bool {
	return s.secureScheme(r) || s.cfg.AllowHTTP || s.local(r)
}

// listenerLoopback reports whether the connection arrived on a loopback
// listener address. Without that information it reports false.
func listenerLoopback(r *http.Request) bool {
	a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok || a == nil {
		return false
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return false
	}
	return ap.Addr().Unmap().IsLoopback()
}

// local reports a plain-HTTP request that never left this machine: a
// loopback listener, a loopback peer that is not a listed proxy, no header
// that proxies add, and a Host of localhost or a loopback address.
func (s *Server) local(r *http.Request) bool {
	if !listenerLoopback(r) {
		return false
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	peer := ap.Addr().Unmap()
	if !peer.IsLoopback() || s.trusted(peer) || forwarded(r.Header) {
		return false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}

// noteUnlistedProxy watches for the sign of a reverse proxy on this host that
// is not listed in AEGIS_TRUSTED_PROXIES: a request from a loopback peer
// that is not a listed proxy, yet carries an Origin or Referer naming a
// host that is not this machine (a browser elsewhere), or a header proxies
// add. Such a proxy makes every client look local: one shared throttle
// bucket and the loopback plain-HTTP exception for everyone. The first
// sighting logs one warning (fixed text, never the header values) and the
// dashboard shows it to admins until restart. It never changes how the
// request is handled.
func (s *Server) noteUnlistedProxy(r *http.Request) {
	if s.proxyWarn.Load() {
		return
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return
	}
	peer := ap.Addr().Unmap()
	if !peer.IsLoopback() || s.trusted(peer) {
		return
	}
	if !forwarded(r.Header) && !remoteBrowserHost(r.Header.Get("Origin")) && !remoteBrowserHost(r.Header.Get("Referer")) {
		return
	}
	if s.proxyWarn.CompareAndSwap(false, true) {
		s.log.Warn("requests from this machine name a browser elsewhere: a reverse proxy here is probably not listed in AEGIS_TRUSTED_PROXIES, so every client shares the local throttle and plain-HTTP exception")
	}
}

// remoteBrowserHost reports whether an Origin or Referer value names a host
// other than localhost or a loopback address. Empty, "null" and values
// that do not parse report false.
func remoteBrowserHost(v string) bool {
	if v == "" || v == "null" || len(v) > 4096 {
		return false
	}
	u, err := url.Parse(v)
	if err != nil || u.Host == "" {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil && a.Unmap().IsLoopback() {
		return false
	}
	return true
}

// forwarded reports whether a request carries a header proxies or CDNs add
// to name the client, in any letter case and with "_" for "-".
func forwarded(h http.Header) bool {
	for name := range h {
		switch n := strings.ReplaceAll(strings.ToLower(name), "_", "-"); {
		case n == "forwarded", n == "via", n == "x-forwarded", strings.HasPrefix(n, "x-forwarded-"),
			n == "x-real-ip", n == "x-client-ip", n == "true-client-ip", n == "cf-connecting-ip":
			return true
		}
	}
	return false
}

// trusted reports whether a is a listed reverse proxy.
func (s *Server) trusted(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// maxForwardHops is how many X-Forwarded-For entries, from the right, are
// examined for the client.
const maxForwardHops = 32

// clientAddr is the peer address, or the client named by a trusted proxy:
// the right-most X-Forwarded-For hop that is not itself a trusted proxy,
// looking at most maxForwardHops entries from the right.
//
// When the walk ends without a client (an entry that is not an address, or
// maxForwardHops trusted entries in a row) it returns the invalid address:
// one shared bucket for unattributable requests, never the proxy's own
// address. Entries left of the client are written by the client and never
// change the result.
func (s *Server) clientAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	peer := ap.Addr().Unmap().WithZone("")
	if !s.trusted(peer) {
		return peer
	}
	vals := r.Header.Values("X-Forwarded-For")
	if len(vals) == 0 {
		return peer
	}
	rest := strings.Join(vals, ",")
	for range maxForwardHops {
		hop := rest
		i := strings.LastIndexByte(rest, ',')
		if i >= 0 {
			hop, rest = rest[i+1:], rest[:i]
		}
		a, err := netip.ParseAddr(strings.TrimSpace(hop))
		if err != nil {
			return netip.Addr{}
		}
		a = a.Unmap().WithZone("")
		if !s.trusted(a) || i < 0 {
			// the client, or the left-most entry: the request started at a
			// listed proxy
			return a
		}
	}
	return netip.Addr{}
}

// secureScheme reports whether the browser reached us over HTTPS: a trusted
// proxy's X-Forwarded-Proto decides (every value must say https), otherwise
// TLS on this connection.
func (s *Server) secureScheme(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !s.trusted(ap.Addr()) || len(r.Header.Values("X-Forwarded-Proto")) == 0 {
		return r.TLS != nil
	}
	n := 0
	for _, line := range r.Header.Values("X-Forwarded-Proto") {
		for _, v := range strings.Split(line, ",") {
			if !strings.EqualFold(strings.TrimSpace(v), "https") {
				return false
			}
			n++
		}
	}
	return n > 0
}

// sameOrigin refuses cross-site requests. Origin, when sent, must be this
// server's scheme, host and port (or the host a trusted proxy reports);
// "null" is refused. A browser that marks the request cross-site
// (Sec-Fetch-Site) is refused. With no Origin (older clients, scripts) the
// SameSite=Strict cookie and the CSRF token still apply.
func (s *Server) sameOrigin(r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs == "cross-site" || sfs == "same-site" {
		return false
	}
	vals := r.Header.Values("Origin")
	if len(vals) > 1 {
		return false
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	if o == "null" {
		return false
	}
	u, err := url.Parse(o)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return false
	}
	scheme := "http"
	if s.secureScheme(r) {
		scheme = "https"
	}
	if u.Scheme != scheme {
		return false
	}
	want := normHost(u.Host, scheme)
	if want == "" {
		return false
	}
	if want == normHost(r.Host, scheme) {
		return true
	}
	fh, ok := s.forwardedHost(r)
	return ok && want == normHost(fh, scheme)
}

// forwardedHost is the browser's host as a trusted proxy reports it: the
// last element of the last X-Forwarded-Host line.
func (s *Server) forwardedHost(r *http.Request) (string, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !s.trusted(ap.Addr()) {
		return "", false
	}
	fh := r.Header.Values("X-Forwarded-Host")
	if len(fh) == 0 {
		return "", false
	}
	parts := strings.Split(fh[len(fh)-1], ",")
	h := strings.TrimSpace(parts[len(parts)-1])
	return h, h != ""
}

// normHost puts a host[:port] in one form for comparing origins: lower case,
// no trailing dot, IPv6 in brackets, no default port. Anything else gives "".
func normHost(hostport, scheme string) string {
	hp := strings.ToLower(strings.TrimSpace(hostport))
	if hp == "" || len(hp) > 300 || strings.ContainsAny(hp, "/@?#\\ \t%") {
		return ""
	}
	host, port := hp, ""
	if h, p, err := net.SplitHostPort(hp); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(hp, "[") && strings.HasSuffix(hp, "]") {
		host = hp[1 : len(hp)-1]
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || strings.ContainsAny(host, "[]") {
		return ""
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strings.Trim(port, "0123456789") != "" {
			return ""
		}
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

// ParseTrustedProxies parses a comma- or space-separated list of addresses
// and CIDR prefixes. It refuses entries that match every address (0.0.0.0/0,
// ::/0), invalid entries, and more than 64 entries. IPv4-mapped IPv6 is
// stored as IPv4.
func ParseTrustedProxies(list string) ([]netip.Prefix, error) {
	fields := strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if len(fields) > 64 {
		return nil, errors.New("too many trusted proxy entries (at most 64)")
	}
	var out []netip.Prefix
	for _, f := range fields {
		var p netip.Prefix
		if strings.Contains(f, "/") {
			pp, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, errors.New("a trusted proxy entry is not an address or CIDR prefix")
			}
			if pp.Addr().Is4In6() && pp.Bits() >= 96 {
				pp = netip.PrefixFrom(pp.Addr().Unmap(), pp.Bits()-96)
			}
			p = pp.Masked()
		} else {
			a, err := netip.ParseAddr(f)
			if err != nil || a.Zone() != "" {
				return nil, errors.New("a trusted proxy entry is not an address or CIDR prefix")
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Bits() == 0 {
			return nil, errors.New("a trusted proxy entry matches every address; list your proxy's address instead")
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// ---- API tokens ----

// TokenPrefix starts every API token.
const TokenPrefix = "sgt_"

// tokenLen is a token's length: the prefix plus 32 random bytes in base64url.
var tokenLen = len(TokenPrefix) + len(auth.Token(32))

// NewAPIToken returns a fresh token and its SHA-256.
func NewAPIToken() (plaintext string, hash [32]byte) {
	plaintext = TokenPrefix + auth.Token(32)
	return plaintext, sha256.Sum256([]byte(plaintext))
}

func wellFormedToken(t string) bool {
	return len(t) == tokenLen && strings.HasPrefix(t, TokenPrefix) && validTokenChars(t[len(TokenPrefix):])
}

// ingestTooMany answers a throttled HTTP ingest request in the ingest's
// own JSON shape (the body never echoes input).
func ingestTooMany(w http.ResponseWriter) {
	const body = `{"error":"rate limited"}`
	hd := w.Header()
	hd.Set("Content-Type", "application/json")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, body)
}

func retryAfter(w http.ResponseWriter, d time.Duration) {
	secs := int((d + time.Second - 1) / time.Second)
	w.Header().Set("Retry-After", strconv.Itoa(max(secs, 1)))
}

// bearer authenticates "Authorization: Bearer <token>" for a Token route.
// It counts failures per client address (tokFails), refuses revoked and
// expired tokens, enforces the scope (counting refusals per token,
// tokDenied), applies the per-token request limit (tokRate) and records last
// use at most once a minute per token.
func (s *Server) bearer(w http.ResponseWriter, r *http.Request, addr netip.Addr, need store.Scope) (store.APIToken, bool) {
	unauthorized := func() {
		w.Header().Set("WWW-Authenticate", `Bearer realm="security-goblin"`)
		plain(w, http.StatusUnauthorized, msgBadToken)
	}
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		unauthorized()
		return store.APIToken{}, false
	}
	ok, wait, first := s.tokFails.Begin(addr)
	if !ok {
		if first {
			s.auditAnon(r, addr, "throttle.block", "api", "bad_tokens")
		}
		retryAfter(w, wait)
		plain(w, http.StatusTooManyRequests, msgTooMany)
		return store.APIToken{}, false
	}
	tok, found := strings.CutPrefix(vals[0], "Bearer ")
	if !found || !wellFormedToken(tok) {
		unauthorized()
		return store.APIToken{}, false
	}
	sum := sha256.Sum256([]byte(tok))
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	t, err := s.st.TokenByHash(ctx, sum[:])
	switch {
	case errors.Is(err, store.ErrNotFound):
		unauthorized()
		return store.APIToken{}, false
	case err != nil:
		s.tokFails.Refund(addr)
		plain(w, http.StatusServiceUnavailable, msgStore)
		return store.APIToken{}, false
	}
	now := s.now()
	if subtle.ConstantTimeCompare(t.Hash, sum[:]) != 1 || t.Revoked || (!t.Expires.IsZero() && !now.Before(t.Expires)) {
		unauthorized()
		return store.APIToken{}, false
	}
	s.tokFails.Succeed(addr)
	key := strconv.FormatInt(t.ID, 10)
	if over, wait := s.tokDenied.Over(key); over {
		retryAfter(w, wait)
		plain(w, http.StatusTooManyRequests, msgTooMany)
		return store.APIToken{}, false
	}
	if !slices.Contains(t.Scopes, need) {
		s.tokDenied.Allow(key)
		plain(w, http.StatusForbidden, msgTokenScope)
		return store.APIToken{}, false
	}
	if ok, wait := s.tokRate.Allow(key); !ok {
		retryAfter(w, wait)
		plain(w, http.StatusTooManyRequests, msgTooMany)
		return store.APIToken{}, false
	}
	s.touch(ctx, t.ID, now)
	t.Hash = nil
	return t, true
}

// touch records a token's last use at most once a minute per token.
func (s *Server) touch(ctx context.Context, id int64, now time.Time) {
	s.touchMu.Lock()
	last, ok := s.touched[id]
	if ok && now.Sub(last) < time.Minute {
		s.touchMu.Unlock()
		return
	}
	if !ok && len(s.touched) >= 4096 {
		var oldest int64
		var at time.Time
		for k, v := range s.touched {
			if at.IsZero() || v.Before(at) {
				oldest, at = k, v
			}
		}
		delete(s.touched, oldest)
	}
	s.touched[id] = now
	s.touchMu.Unlock()
	if err := s.st.TouchToken(ctx, id, now); err != nil {
		s.log.Warn("recording an API token's last use failed")
	}
}
