package provider

import (
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
)

// Suite paths (4.2, 6.2 to 6.6, 3.5).
const (
	PathStart    = "/api/suite/v1/pair/start"
	PathFinish   = "/api/suite/v1/pair/finish"
	PathStatus   = "/api/suite/v1/pair/status"
	PathRevoke   = "/api/suite/v1/revoke"
	PathRotate   = "/api/suite/v1/rotate"
	PathIdentity = "/api/suite/v1/identity"
)

// suiteClaim is what the guard claims (4.1).
const suiteClaim = "/api/suite"

// maxBody is the guard's uniform read (4.1 step 1): every request is read
// to 8 KiB + 1 before any answer is chosen.
const maxBody = 8 << 10

// route is one suite route: its method and its handler.
type route struct {
	method string
	serve  func(st *state, c *call, r *http.Request)
}

// call is what the guard checked about a request: its canonical path and
// query and the body it read. Only the guard makes one with the mark; a
// handler given one without it refuses (4.1: suite handlers fail closed).
// The request itself travels beside it, never inside.
type call struct {
	mark  *guardMark
	w     http.ResponseWriter
	path  string
	query string
	body  []byte
	over  bool // the body was longer than maxBody
}

type guardMark struct{ _ byte }

var theMark = &guardMark{}

func (c *call) guarded() bool { return c != nil && c.mark == theMark }

// Guard is the suite guard (4.1), in front of the server's router next. It
// claims a request when the raw target (r.RequestURI) or the path the
// router matches (r.URL.Path, as decoded, cleaned or not, absolute form
// included) starts with /api/suite; everything else goes to next
// untouched. For a claimed request, in order:
//  1. the body is read to 8 KiB + 1 with a plain bounded read, whatever
//     the path, method or state (never http.MaxBytesReader, which adds
//     Connection: close at its limit);
//  2. a target that is not canonical (6.2's rules, the raw target and the
//     router's view agreeing, no absolute form) or a request that carries
//     Content-Encoding gets the identical unsigned 401;
//  3. a canonical path that names no suite route, or a method the route
//     does not have (HEAD included), gets the unknown-path bytes;
//  4. the route's handler runs, given the guard's checked call.
//
// Suite routes live on their own exact-path table, reachable only from
// here. p may be nil (pairing off): every canonical suite path is then
// unknown.
func Guard(p *Provider, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !claims(r) {
			next.ServeHTTP(w, r)
			return
		}
		body, over, err := readBody(r)
		p2, q, ok := canonical(r)
		if err != nil || !ok {
			writeUnsigned(w)
			return
		}
		var rt route
		found := false
		var st *state
		if p != nil {
			st = p.state()
			rt, found = st.routes[p2]
		}
		if !found || r.Method != rt.method {
			writeUnknown(w)
			return
		}
		if st.frozen.Load() && p.RecordsFrozen() {
			// P2-3: an unsettled records write; every suite request is
			// refused until the records read back (unsettled.go). This
			// is only the cheap early answer: a freeze can begin after
			// it, so every handler decides again, under the lock it
			// serves under (lockServe), and no signed answer leaves while
			// frozen (sealAnswer).
			writeUnsigned(w)
			return
		}
		rt.serve(st, &call{mark: theMark, w: w, path: p2, query: q, body: body, over: over}, r)
	})
}

// claims is 4.1's double claim. Every string it tests holds "suite" when
// it starts with /api/suite, and each comes from the raw target or the
// decoded path (EscapedPath keeps its letters, Clean only removes bytes),
// so a request whose two hold no "suite" is never claimed: the check most
// requests take costs no allocation (TestClaimsIsCheapAndExact).
func claims(r *http.Request) bool {
	if !strings.Contains(r.RequestURI, "suite") && !strings.Contains(r.URL.Path, "suite") {
		return false
	}
	for _, s := range []string{r.RequestURI, r.URL.Path, r.URL.EscapedPath(), path.Clean("/" + r.URL.Path)} {
		if strings.HasPrefix(s, suiteClaim) {
			return true
		}
	}
	return false
}

// readBody reads the body to maxBody + 1 bytes and reports whether there
// was more. A body that cannot be read (a broken chunked encoding) is an
// error, which the guard answers like a non-canonical target.
func readBody(r *http.Request) ([]byte, bool, error) {
	if r.Body == nil {
		return nil, false, nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > maxBody {
		return b[:maxBody], true, nil
	}
	return b, false, nil
}

// canonical checks the raw target against 6.2's canonical rules and that
// the router's view of it is the same request: origin form, the escaped
// path and the raw query exactly as sent, no fragment, no Content-Encoding.
func canonical(r *http.Request) (string, string, bool) {
	raw := r.RequestURI
	if !strings.HasPrefix(raw, "/") || len(r.Header.Values("Content-Encoding")) > 0 {
		return "", "", false
	}
	p, q, err := kit.CanonicalTarget(raw)
	if err != nil {
		return "", "", false
	}
	u := r.URL
	if u.Host != "" || u.Opaque != "" || u.Fragment != "" || u.EscapedPath() != p || u.RawQuery != q {
		return "", "", false
	}
	return p, q, true
}

// routeTable is the suite's exact-path table: the pairing routes, the
// signed routes and the views. It refuses, at New, a view whose path is
// not canonical, whose method is not GET or POST, that has no Serve or no
// bundle this version offers (a view always needs a grant), or that is
// routed twice.
func (st *state) routeTable() (map[string]route, error) {
	t := map[string]route{
		PathStart:    {http.MethodPost, (*state).serveStart},
		PathFinish:   {http.MethodPost, (*state).serveFinish},
		PathStatus:   {http.MethodGet, (*state).serveStatus},
		PathRevoke:   {http.MethodPost, (*state).serveRevoke},
		PathRotate:   {http.MethodPost, (*state).serveRotate},
		PathIdentity: {http.MethodGet, (*state).serveIdentity},
	}
	for _, v := range st.cfg.Views {
		v := v
		p, q, err := kit.CanonicalTarget(v.Path)
		_, offered := st.offered(v.Bundle)
		_, dup := t[v.Path]
		if err != nil || p != v.Path || q != "" || (v.Method != http.MethodGet && v.Method != http.MethodPost) ||
			v.Serve == nil || v.Bundle == "" || !offered || dup {
			return nil, ErrView
		}
		t[v.Path] = route{v.Method, func(st *state, c *call, r *http.Request) { st.serveView(c, r, v) }}
	}
	return t, nil
}
