package web

import (
	"context"
	"net/http"
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Mount attaches another package's handler to the route table. The guard
// applies exactly as for a core route: Viewer and Admin mounts need a
// session (and a CSRF token on POST), Token mounts a scoped bearer token
// (GET only).
//
// Pattern is "METHOD /path" for one exact path, or "METHOD /path/" (ending
// in "/") for that path and every plain path below it (no escapes, no empty,
// "." or ".." segment; at most 512 bytes below the prefix). A subtree may
// not overlap any other route.
//
// Public mounts are refused except the patterns in selfAuthPatterns: machine
// endpoints whose handler authenticates every request itself (HTTP ingest's
// per-source bearer token). Adding one is a security decision pinned by
// TestSelfAuthMountsPinned.
type Mount struct {
	Pattern   string
	Access    Access
	Scope     store.Scope // Token mounts only
	Handler   http.Handler
	BodyLimit int64 // 0 = DefaultBodyLimit; ingest sets its own maximum body
}

// selfAuthPatterns are the only Public mounts allowed. The handler, not the
// guard, authenticates: no session cookie, CSRF token or same-origin check
// applies (a bearer token is not an ambient credential, so CSRF does not).
var selfAuthPatterns = []string{IngestPattern}

// TokenChecker is implemented by a self-authenticating mount handler (the
// HTTP ingest) so the guard can throttle bad tokens per client address the
// way it does for API bearer tokens: a request whose token is not valid
// counts against its address, and once the address is over the limit it
// gets 429 before the handler runs (audited once per block through the
// anonymous-audit limit). A request with a valid token never consults the
// throttle, so bad tokens from one address never slow a valid one.
type TokenChecker interface {
	// Authenticated reports whether r carries a currently valid token.
	// It must be cheap (no I/O): it runs before the handler.
	Authenticated(r *http.Request) bool
	// CountUnauthenticated counts a request the guard refused for its
	// token, so the handler's own refusal counters stay complete.
	CountUnauthenticated()
}

type mountCtxKey struct{}

// MountCtx returns what the guard established for a mounted handler's
// request (session, token, client address); nil outside a mount.
func MountCtx(r *http.Request) *Ctx {
	c, _ := r.Context().Value(mountCtxKey{}).(*Ctx)
	return c
}

// mountRoutes turns mounts into routes. Anything malformed panics at
// start-up, like a bad core route.
func mountRoutes(ms []Mount) []Route {
	out := make([]Route, 0, len(ms))
	for _, m := range ms {
		method, path, ok := strings.Cut(m.Pattern, " ")
		if !ok || m.Handler == nil {
			panic("web: mount " + m.Pattern + " needs \"METHOD /path\" and a handler")
		}
		r := Route{Method: method, Path: path, Access: m.Access, Scope: m.Scope, BodyLimit: m.BodyLimit}
		if path != "/" && strings.HasSuffix(path, "/") {
			r.subtree = true
		}
		if m.Access == Public {
			r.selfAuth = true // checkPattern refuses it unless pinned
			r.tokens, _ = m.Handler.(TokenChecker)
		}
		h := m.Handler
		r.Handle = func(w http.ResponseWriter, req *http.Request, c *Ctx) {
			h.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), mountCtxKey{}, c)))
		}
		out = append(out, r)
	}
	return out
}

// IngestPattern is the HTTP ingest mount: the one self-authenticating
// Public route (selfAuthPatterns).
const IngestPattern = "POST /api/v1/ingest"

// ProductionMounts returns the mounts the serve command attaches to the
// web listener, so the route-inventory test pins the same table the
// production listener answers (RC-AUTH-4). Today that is the HTTP ingest,
// whose handler checks each source's bearer token itself.
func ProductionMounts(ingest http.Handler, ingestBodyLimit int64) []Mount {
	return []Mount{{Pattern: IngestPattern, Access: Public, Handler: ingest, BodyLimit: ingestBodyLimit}}
}
