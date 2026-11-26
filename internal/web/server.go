// Package web is Security Goblin's web UI and machine API core: the route
// table with per-route access levels, an exact-path router, the guard that
// enforces sessions, roles, CSRF and API token scopes, secure headers,
// first-run setup, sign-in, account, user, token and audit pages, and the
// TLS/http.Server helpers.
//
// Adapted from Queue Goblin internal/server (AGPL-3.0-or-later, same
// author): the route Access table, exact-path router, guard, secure headers,
// proxy/origin logic, cookies and sign-in/setup/password flows. Nothing
// arr-specific is ported.
//
// Security properties:
//   - deny by default: every route declares Public, Viewer, Admin or Token
//     (with a scope); a route with no level panics at start-up, and a test
//     pins the exact public route list;
//   - exact paths only: no redirects to cleaned paths, no case folding, no
//     escaped-letter matches; anything unknown, or a known path with a method
//     it does not have, is 404 before any access check;
//   - every non-GET route passes a same-origin check and a CSRF token (the
//     session's, or a pre-session form token for sign-in and setup) in the
//     guard, never in a handler;
//   - no JavaScript is served, and the CSP forbids it.
//
// What is NOT guaranteed:
//   - sessions live in memory: a restart signs everyone out, and two
//     processes do not share sessions;
//   - a session is not re-checked against the database on every request:
//     handlers that change a user's password, role or enabled state end that
//     user's sessions (auth.Sessions.DeleteForUser);
//   - audit writes are best effort: if the store refuses one the action still
//     happens and the failure is logged;
//   - plain HTTP is allowed only on a loopback listener for loopback clients,
//     or when AllowHTTP is set; on a trusted network with AllowHTTP, cookies
//     travel in clear text.
package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/auth"
	"github.com/UnixDaemon12/security-goblin/internal/notify"
	"github.com/UnixDaemon12/security-goblin/internal/store"
	"github.com/UnixDaemon12/security-goblin/internal/vault"
)

// DefaultBodyLimit caps request bodies for UI routes.
const DefaultBodyLimit = 64 << 10

// Access says who may reach a route. The zero value is invalid on purpose.
type Access uint8

const (
	// Public: anyone. Only sign-in, setup, static files and the liveness
	// probe, none of which says anything about the system.
	Public Access = iota + 1
	// Viewer: a signed-in session with role viewer or admin.
	Viewer
	// Admin: a signed-in session with role admin.
	Admin
	// Token: an API bearer token whose scopes include the route's Scope.
	// GET only; sessions never reach Token routes.
	Token
)

func (a Access) String() string {
	switch a {
	case Public:
		return "public"
	case Viewer:
		return "viewer"
	case Admin:
		return "admin"
	case Token:
		return "token"
	}
	return "invalid"
}

// Ctx is what the guard established for a request.
type Ctx struct {
	Session *auth.Session   // Viewer and Admin routes
	Token   *store.APIToken // Token routes; never holds the plaintext
	ID      int64           // the {id} path segment, when the route has one
	Form    map[string][]string
	Addr    netip.Addr // client address (after trusted proxies)
	cookie  *string    // the session cookie value, for sign-out and rotation
	access  Access     // the route's access level (Viewer or Admin for sessions)
}

// HandlerFunc serves a guarded request.
type HandlerFunc func(w http.ResponseWriter, r *http.Request, c *Ctx)

// Route is one registered route.
type Route struct {
	Method    string // GET or POST
	Path      string // exact path; the last segment may be "{id}"
	Access    Access
	Scope     store.Scope // Token routes only
	Handle    HandlerFunc
	BodyLimit int64 // 0 = DefaultBodyLimit

	subtree  bool         // from a Mount whose pattern ends in "/": every path below Path
	selfAuth bool         // from a pinned self-authenticating Mount (see selfAuthPatterns)
	tokens   TokenChecker // the self-authenticating handler's token check, if it has one
}

// RouteInfo describes a route without its handler.
type RouteInfo struct {
	Method string
	Path   string
	Access Access
	Scope  store.Scope
}

// Config is the server configuration.
type Config struct {
	DataDir        string         // setup-code lives here
	AllowHTTP      bool           // AEGIS_ALLOW_HTTP=1: sessions over plain HTTP from any address
	TrustedProxies []netip.Prefix // from ParseTrustedProxies
	// RawRetentionEnv is AEGIS_RAW_RETENTION ("0" or "1"; "" unset). When
	// set, the server replaces the stored raw-line choice with it at each
	// start; the settings page says so.
	RawRetentionEnv string
	// Limits; zero means the documented default.
	SessionIdle time.Duration
	// MaxConns is AEGIS_MAX_CONNS: connections the web listener holds open
	// at once (LimitListener). Zero means DefaultMaxConns; out-of-range
	// values are clamped to MinMaxConns..MaxMaxConns.
	MaxConns        int
	SessionAbsolute time.Duration
	MaxSessions     int
	// AnonAuditPerWindow is how many audit rows clients that have not
	// signed in may cause per 15 minutes, across all addresses (throttle
	// blocks; see auth.AuditLimiter). Zero means auth.DefaultAuditPerWindow
	// (32); other values are clamped to 1..1024.
	AnonAuditPerWindow int
	// BackupKeep is how many backups the settings page keeps (oldest
	// removed after each new one); 0 means DefaultBackupKeep.
	BackupKeep int
}

// Deps are the server's collaborators.
type Deps struct {
	Store  store.Store  // required
	Vault  *vault.Store // optional
	Clock  func() time.Time
	Logger *slog.Logger
	// Routes, when set, returns extra routes for later builds. They pass
	// the same guard; a duplicate panics.
	Routes func() []Route
	// Mounts attach other packages' handlers (HTTP ingest, suite pairing)
	// to the route table under the same guard. See Mount.
	Mounts []Mount
	// Status reports the engine's health for the dashboard and
	// /api/v1/status. Nil shows the engine as unknown, never as fine.
	Status StatusProvider
	// Hooks are optional callbacks into the running service. A nil hook
	// shows its feature as not available.
	Hooks Hooks
	// About is shown on the settings page.
	About About
	// Pairing is the suite pairing page's provider; its zero value shows
	// pairing as off.
	Pairing PairingDeps
	// NotifierStatus reports the notifier's state for the settings page;
	// nil shows it as not available.
	NotifierStatus func() notify.Status
	// NotifierURL reads the notification URL; nil reads the vault.
	NotifierURL NotifierURLSource
	// Listeners says which syslog listeners run, so the Sources pages can
	// warn about an enabled source whose transport has none. Its zero
	// value (Known false) shows no warning.
	Listeners Listeners
}

// Server is the web server core.
type Server struct {
	cfg    Config
	st     store.Store
	vault  *vault.Store
	now    func() time.Time
	log    *slog.Logger
	routes []Route
	conns  connLimit // LimitListener's count, cap and refusals
	status StatusProvider
	hooks  Hooks
	about  About

	pairing        PairingDeps
	notifierStatus func() notify.Status
	notifyURL      NotifierURLSource
	listeners      Listeners

	sessions  *auth.Sessions
	throttle  *auth.Throttle     // sign-in, setup and re-authentication
	tokFails  *auth.Throttle     // bad bearer tokens per address
	ingFails  *auth.Throttle     // bad HTTP ingest source tokens per address
	tokRate   *auth.Limiter      // requests per token
	tokDenied *auth.Limiter      // scope refusals per token
	anonAudit *auth.AuditLimiter // audit rows caused by clients not signed in
	touchMu   sync.Mutex
	touched   map[int64]time.Time

	userMu   sync.Mutex // serializes user changes and session creation after a password check
	strikeMu sync.Mutex
	strikes  map[string]int // session ID -> wrong re-authentications

	bgCtx    context.Context // background work; Close cancels it
	bgCancel context.CancelFunc
	bkMu     sync.Mutex
	bk       backupState
	bkWG     sync.WaitGroup

	proxyWarn atomic.Bool // an unlisted same-host reverse proxy was seen (see noteUnlistedProxy)

	healthToken string // per-boot token for /healthz/detection; "" = refused (health.go)

	ready     atomic.Bool // at least one user exists (never goes back)
	setupMu   sync.Mutex
	setupCode string
	setupMade time.Time
	published bool
	fileCode  string

	handler http.Handler
}

// New builds a Server. It fails when the store cannot say whether a user
// exists (fail closed: no setup page is offered on a store error).
func New(cfg Config, deps Deps) (*Server, error) {
	if deps.Store == nil {
		return nil, errors.New("web: a store is required")
	}
	for _, p := range cfg.TrustedProxies {
		if !p.IsValid() || p.Bits() == 0 {
			return nil, errors.New("web: a trusted proxy entry is invalid or matches every address")
		}
	}
	if cfg.BackupKeep < 0 || cfg.BackupKeep > MaxBackupKeep {
		return nil, errors.New("web: the number of backups to keep must be 0 (default) to 1000")
	}
	if deps.Clock == nil {
		deps.Clock = time.Now
	}
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.DiscardHandler)
	}
	s := &Server{cfg: cfg, st: deps.Store, vault: deps.Vault, now: deps.Clock, log: deps.Logger,
		status: deps.Status, hooks: deps.Hooks, about: deps.About,
		pairing: deps.Pairing, notifierStatus: deps.NotifierStatus, notifyURL: deps.NotifierURL, listeners: deps.Listeners,
		touched: map[int64]time.Time{}, strikes: map[string]int{}}
	s.bgCtx, s.bgCancel = context.WithCancel(context.Background())
	s.sessions = auth.NewSessions(s.now)
	s.conns.max = DefaultMaxConns
	if cfg.MaxConns != 0 {
		s.conns.max = int64(min(max(cfg.MaxConns, MinMaxConns), MaxMaxConns))
	}
	if cfg.SessionIdle > 0 {
		s.sessions.Idle = cfg.SessionIdle
	}
	if cfg.SessionAbsolute > 0 {
		s.sessions.Absolute = cfg.SessionAbsolute
	}
	if cfg.MaxSessions > 0 {
		s.sessions.Max = cfg.MaxSessions
	}
	s.sessions.Ended = s.sessionEnded
	s.throttle = auth.NewThrottle(s.now)
	s.tokFails = auth.NewThrottle(s.now)
	s.tokFails.PerAddr, s.tokFails.Global = 10, 200
	s.ingFails = auth.NewThrottle(s.now)
	s.ingFails.PerAddr, s.ingFails.Global = 10, 200
	s.tokRate = auth.NewLimiter(600, time.Minute, 4096, s.now)
	s.tokDenied = auth.NewLimiter(10, 15*time.Minute, 4096, s.now)
	s.anonAudit = auth.NewAuditLimiter(cfg.AnonAuditPerWindow, s.now)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n, err := s.st.UserCount(ctx)
	if err != nil {
		s.bgCancel()
		return nil, errors.New("web: cannot count users in the store")
	}
	if n > 0 {
		s.ready.Store(true)
		s.removeLeftoverSetupFile()
	} else {
		s.setupCode, s.setupMade = auth.Token(16), s.now()
	}
	s.routes = s.coreRoutes()
	if deps.Routes != nil {
		s.routes = append(s.routes, deps.Routes()...)
	}
	s.routes = append(s.routes, mountRoutes(deps.Mounts)...)
	s.handler = s.buildRouter(s.routes)
	s.publishHealthToken()
	return s, nil
}

// Handler is the full HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

// Sessions exposes the session store (for the serve command's sweep timer
// and tests).
func (s *Server) Sessions() *auth.Sessions { return s.sessions }

// Routes lists every route and who may reach it, mounts included.
func (s *Server) Routes() []RouteInfo {
	out := make([]RouteInfo, 0, len(s.routes))
	for _, r := range s.routes {
		out = append(out, RouteInfo{Method: r.Method, Path: r.Path, Access: r.Access, Scope: r.Scope})
	}
	return out
}

// Maintain runs timers until ctx ends: session sweep and setup-code
// rotation, every 30 seconds.
func (s *Server) Maintain(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sessions.Sweep()
			s.SweepSetupCode()
			s.flushAnonAudit()
		}
	}
}

func (s *Server) coreRoutes() []Route {
	r := []Route{
		{Method: "GET", Path: "/healthz", Access: Public, Handle: s.healthz},
		{Method: "GET", Path: "/healthz/detection", Access: Public, Handle: s.healthzDetection},
		{Method: "GET", Path: "/login", Access: Public, Handle: s.loginPage},
		{Method: "POST", Path: "/login", Access: Public, Handle: s.loginPost},
		{Method: "GET", Path: "/setup", Access: Public, Handle: s.setupPage},
		{Method: "POST", Path: "/setup", Access: Public, Handle: s.setupPost},

		{Method: "GET", Path: "/", Access: Viewer, Handle: s.dashboardPage},
		{Method: "POST", Path: "/logout", Access: Viewer, Handle: s.logoutPost},
		{Method: "GET", Path: "/account", Access: Viewer, Handle: s.accountPage},
		{Method: "POST", Path: "/account/password", Access: Viewer, Handle: s.passwordPost},

		{Method: "GET", Path: "/users", Access: Admin, Handle: s.usersPage},
		{Method: "POST", Path: "/users/create", Access: Admin, Handle: s.userCreatePost},
		{Method: "POST", Path: "/users/disable", Access: Admin, Handle: s.userDisablePost},
		{Method: "POST", Path: "/users/enable", Access: Admin, Handle: s.userEnablePost},
		{Method: "POST", Path: "/users/role", Access: Admin, Handle: s.userRolePost},
		{Method: "POST", Path: "/users/password", Access: Admin, Handle: s.userPasswordPost},
		{Method: "POST", Path: "/users/delete", Access: Admin, Handle: s.userDeletePost},
		{Method: "GET", Path: "/tokens", Access: Admin, Handle: s.tokensPage},
		{Method: "POST", Path: "/tokens/create", Access: Admin, Handle: s.tokenCreatePost},
		{Method: "POST", Path: "/tokens/revoke", Access: Admin, Handle: s.tokenRevokePost},
		{Method: "GET", Path: "/audit", Access: Admin, Handle: s.auditPage},

		{Method: "GET", Path: "/incidents", Access: Viewer, Handle: s.incidentsPage},
		{Method: "GET", Path: "/incidents/{id}", Access: Viewer, Handle: s.incidentPage},
		{Method: "POST", Path: "/incidents/status/{id}", Access: Admin, Handle: s.incidentStatusPost},
		{Method: "POST", Path: "/incidents/note/{id}", Access: Admin, Handle: s.incidentNotePost},
		{Method: "POST", Path: "/incidents/snooze/{id}", Access: Admin, Handle: s.incidentSnoozePost},
		{Method: "POST", Path: "/incidents/export/{id}", Access: Admin, Handle: s.incidentExportPost},
		{Method: "GET", Path: "/events", Access: Viewer, Handle: s.eventsPage},

		{Method: "GET", Path: "/sources", Access: Viewer, Handle: s.sourcesPage},
		{Method: "GET", Path: "/sources/new", Access: Admin, Handle: s.sourceNewPage},
		{Method: "POST", Path: "/sources/new", Access: Admin, Handle: s.sourceCreatePost},
		{Method: "GET", Path: "/sources/edit", Access: Admin, Handle: s.sourceEditPage},
		{Method: "POST", Path: "/sources/edit", Access: Admin, Handle: s.sourceUpdatePost},
		{Method: "POST", Path: "/sources/delete", Access: Admin, Handle: s.sourceDeletePost},
		{Method: "POST", Path: "/sources/rotate", Access: Admin, Handle: s.sourceRotatePost},

		{Method: "GET", Path: "/settings", Access: Admin, Handle: s.settingsPage},
		{Method: "POST", Path: "/settings/storage", Access: Admin, Handle: s.settingsStoragePost},
		{Method: "POST", Path: "/settings/size", Access: Admin, Handle: s.settingsSizePost},
		{Method: "POST", Path: "/settings/evidence", Access: Admin, Handle: s.settingsEvidencePost},
		{Method: "POST", Path: "/settings/webhook", Access: Admin, Handle: s.settingsWebhookPost},
		{Method: "POST", Path: "/settings/webhook/test", Access: Admin, Handle: s.settingsWebhookTestPost},
		{Method: "POST", Path: "/settings/backup", Access: Admin, Handle: s.settingsBackupPost},
		{Method: "POST", Path: "/settings/notifier", Access: Admin, Handle: s.settingsNotifierPost},
		{Method: "POST", Path: "/settings/notifier/reset", Access: Admin, Handle: s.settingsNotifierResetPost},
		{Method: "GET", Path: "/settings/pairing", Access: Admin, Handle: s.pairingPage},
		{Method: "POST", Path: "/settings/pairing/open", Access: Admin, Handle: s.pairingOpenPost},
		{Method: "POST", Path: "/settings/pairing/close", Access: Admin, Handle: s.pairingClosePost},
		{Method: "POST", Path: "/settings/pairing/approve", Access: Admin, Handle: s.pairingApprovePost},
		{Method: "POST", Path: "/settings/pairing/deny", Access: Admin, Handle: s.pairingDenyPost},
		{Method: "POST", Path: "/settings/pairing/revoke", Access: Admin, Handle: s.pairingRevokePost},
		{Method: "POST", Path: "/settings/pairing/resume", Access: Admin, Handle: s.pairingResumePost},
		{Method: "POST", Path: "/settings/pairing/disconnect", Access: Admin, Handle: s.pairingDisconnectPost},
		{Method: "POST", Path: "/settings/pairing/rotate", Access: Admin, Handle: s.pairingRotatePost},

		{Method: "GET", Path: "/api/v1/incidents", Access: Token, Scope: store.ScopeReadIncidents, Handle: s.apiIncidents},
		{Method: "GET", Path: "/api/v1/incidents/summary", Access: Token, Scope: store.ScopeReadIncidents, Handle: s.apiIncidentSummary},
		{Method: "GET", Path: "/api/v1/incidents/{id}", Access: Token, Scope: store.ScopeReadIncidents, Handle: s.apiIncident},
		{Method: "GET", Path: "/api/v1/coverage", Access: Token, Scope: store.ScopeReadCoverage, Handle: s.apiCoverage},
		{Method: "GET", Path: "/api/v1/events", Access: Token, Scope: store.ScopeReadEvents, Handle: s.apiEvents},
		{Method: "GET", Path: "/api/v1/status", Access: Token, Scope: store.ScopeReadCoverage, Handle: s.apiStatus},
	}
	for _, p := range staticPaths() {
		r = append(r, Route{Method: "GET", Path: p, Access: Public, Handle: s.staticFile})
	}
	return r
}

// ---- router ----

// pathBytes are the bytes a route path may hold (RFC 3986 unreserved and
// sub-delimiters, ":", "@", "/"): bytes r.URL.EscapedPath() keeps as sent.
const pathBytes = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/"

const paramSeg = "{id}"

type entry struct {
	Route
	h http.HandlerFunc
}

type router struct {
	exact   map[string]map[string]*entry // path -> method -> entry
	param   map[string]map[string]*entry // prefix ending in "/" -> method -> entry
	subtree map[string]map[string]*entry // prefix ending in "/" -> method -> entry (mounts only)
}

// checkPattern panics, at start-up, on a route the router would never match
// as written or that is not safe to register.
func checkPattern(r Route) (prefix string, isParam bool) {
	name := r.Method + " " + r.Path
	switch {
	case r.Method != http.MethodGet && r.Method != http.MethodPost:
		panic("web: route " + name + " must be GET or POST")
	case r.Handle == nil:
		panic("web: route " + name + " has no handler")
	case r.Access < Public || r.Access > Token:
		panic("web: route " + name + " has no access level")
	case r.Access == Token && r.Scope == "":
		panic("web: token route " + name + " has no scope")
	case r.Access != Token && r.Scope != "":
		panic("web: route " + name + " declares a scope but is not a token route")
	case r.Access == Token && r.Method != http.MethodGet:
		panic("web: token route " + name + " must be GET")
	case r.BodyLimit < 0 || r.BodyLimit > 16<<20:
		panic("web: route " + name + " has an invalid body limit")
	case r.subtree && (len(r.Path) < 3 || !strings.HasSuffix(r.Path, "/") || strings.Contains(r.Path, "{")):
		panic("web: subtree route " + name + " must end in / below the root and hold no {id}")
	case r.selfAuth && (r.Access != Public || r.Method != http.MethodPost || !slices.Contains(selfAuthPatterns, name)):
		panic("web: route " + name + " is not a pinned self-authenticating route")
	case !strings.HasPrefix(r.Path, "/") || strings.Contains(r.Path, "//") || (r.Path != "/" && !r.subtree && strings.HasSuffix(r.Path, "/")):
		panic("web: route " + name + " is not an exact path")
	}
	path := r.Path
	if p, ok := strings.CutSuffix(path, "/"+paramSeg); ok {
		path, prefix, isParam = p, p+"/", true
	}
	if strings.ContainsAny(path, "{}") {
		panic("web: route " + name + " may hold {id} only as its last segment")
	}
	for i := 0; i < len(path); i++ {
		if strings.IndexByte(pathBytes, path[i]) < 0 {
			panic("web: route " + name + " has a byte outside the exact-path set")
		}
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			panic("web: route " + name + " has a dot segment")
		}
	}
	return prefix, isParam
}

func (s *Server) buildRouter(routes []Route) http.Handler {
	rt := &router{exact: map[string]map[string]*entry{}, param: map[string]map[string]*entry{}, subtree: map[string]map[string]*entry{}}
	for _, r := range routes {
		prefix, isParam := checkPattern(r)
		table, key := rt.exact, r.Path
		switch {
		case isParam:
			table, key = rt.param, prefix
		case r.subtree:
			table = rt.subtree
		}
		if table[key] == nil {
			table[key] = map[string]*entry{}
		}
		if _, dup := table[key][r.Method]; dup {
			panic("web: route " + r.Method + " " + r.Path + " is registered twice")
		}
		e := &entry{Route: r}
		e.h = s.guard(e)
		table[key][r.Method] = e
	}
	// A mounted subtree owns everything below it: no other route may live
	// there, so a mount can never shadow (or be shadowed by) a core route.
	for p := range rt.subtree {
		for _, tbl := range []map[string]map[string]*entry{rt.exact, rt.param} {
			for k := range tbl {
				if strings.HasPrefix(k, p) || strings.HasPrefix(p, k) && k != "/" && strings.HasSuffix(k, "/") {
					panic("web: mounted subtree " + p + " overlaps route " + k)
				}
			}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.secureHeaders(w, r)
		s.noteUnlistedProxy(r)
		methods, id, ok := rt.match(r.URL.EscapedPath())
		if !ok {
			notFound(w)
			return
		}
		m := r.Method
		if m == http.MethodHead {
			m = http.MethodGet
		}
		e := methods[m]
		if e == nil {
			notFound(w)
			return
		}
		limit := e.BodyLimit
		if limit == 0 {
			limit = DefaultBodyLimit
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		r = r.WithContext(context.WithValue(r.Context(), idKey{}, id))
		r.Pattern = e.Method + " " + e.Path
		e.h(w, r)
	})
}

type idKey struct{}

// match finds the routes for an escaped request path: an exact path first,
// then a "{id}" route whose prefix matches and whose last segment is a
// strict positive decimal integer, then a mounted subtree whose remaining
// path is plain (see subtreeRest).
func (rt *router) match(path string) (map[string]*entry, int64, bool) {
	if m, ok := rt.exact[path]; ok {
		return m, 0, true
	}
	i := strings.LastIndexByte(path, '/')
	if i < 0 {
		return nil, 0, false
	}
	if m, ok := rt.param[path[:i+1]]; ok {
		if id, ok := ParseID(path[i+1:]); ok {
			return m, id, true
		}
	}
	if len(rt.subtree) == 0 {
		return nil, 0, false
	}
	best := ""
	for p := range rt.subtree {
		if len(p) > len(best) && strings.HasPrefix(path, p) {
			best = p
		}
	}
	if best == "" || !subtreeRest(path[len(best):]) {
		return nil, 0, false
	}
	return rt.subtree[best], 0, true
}

// subtreeRest reports whether the part of a path below a mounted subtree is
// plain: at most 512 bytes from the exact-path set (no escapes), no empty,
// "." or ".." segment. It may be empty (the subtree root itself).
func subtreeRest(rest string) bool {
	if rest == "" {
		return true
	}
	if len(rest) > 512 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if strings.IndexByte(pathBytes, rest[i]) < 0 {
			return false
		}
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// ParseID parses a strict positive decimal id: 1 to 19 ASCII digits, no sign,
// no leading zero, at most math.MaxInt64.
func ParseID(s string) (int64, bool) {
	if len(s) < 1 || len(s) > 19 || s[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

func notFound(w http.ResponseWriter) {
	plain(w, http.StatusNotFound, "not found")
}

// plain writes a short fixed text answer. msg must never hold request data.
func plain(w http.ResponseWriter, status int, msg string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Del("Content-Length")
	w.WriteHeader(status)
	_, _ = fmt.Fprintln(w, msg)
}
