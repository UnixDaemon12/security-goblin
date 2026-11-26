package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"sort"
	"strings"
	"sync"
)

//go:embed templates/*.html static/*
var webFS embed.FS

// CSP is the Content-Security-Policy on every response: no script at all,
// styles and images from this origin only (data: images for inline icons),
// forms to this origin only, never framed. Same as Queue Goblin.
const CSP = "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// secureHeaders sets the headers every response carries.
func (s *Server) secureHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Content-Type-Options", "nosniff")
	// "same-origin", not "no-referrer": with no-referrer browsers send
	// "Origin: null" on form posts, which the same-origin check refuses.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
	if s.secureScheme(r) {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	h.Set("Cache-Control", "no-store")
}

// ---- static files ----

type asset struct {
	ctype   string
	body    []byte
	version string
}

var assetTypes = map[string]string{".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}

var assets = sync.OnceValue(func() map[string]*asset {
	out := map[string]*asset{}
	err := fs.WalkDir(webFS, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		body, err := webFS.ReadFile(p)
		if err != nil {
			return err
		}
		ct := assetTypes[path.Ext(p)]
		if ct == "" {
			ct = "application/octet-stream"
		}
		sum := sha256.Sum256(body)
		out["/"+p] = &asset{ctype: ct, body: body, version: hex.EncodeToString(sum[:])[:12]}
		return nil
	})
	if err != nil {
		panic("web: cannot read embedded static files")
	}
	return out
})

func staticPaths() []string {
	var out []string
	for p := range assets() {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (s *Server) staticFile(w http.ResponseWriter, r *http.Request, _ *Ctx) {
	a := assets()[r.URL.EscapedPath()]
	if a == nil {
		notFound(w)
		return
	}
	h := w.Header()
	h.Set("Content-Type", a.ctype)
	h.Set("Cache-Control", "public, max-age=86400")
	h.Set("ETag", `"`+a.version+`"`)
	if r.Header.Get("If-None-Match") == `"`+a.version+`"` {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(a.body)
}

// assetURL is the path a page links a static file by, with a version query
// so a new build is fetched fresh. The router ignores the query.
func assetURL(name string) string {
	a := assets()["/static/"+name]
	if a == nil {
		panic("web: no static file " + name)
	}
	return "/static/" + name + "?v=" + a.version
}

// ---- templates ----

type page struct {
	Title   string
	Nav     string
	User    string
	Role    string
	IsAdmin bool
	CSRF    string
	Error   string
	Notice  string
	Data    any
	CSS     string
	Logo    string
}

var templates = sync.OnceValue(func() map[string]*template.Template {
	funcs := template.FuncMap{"join": strings.Join, "vis": vis, "visLines": visLines}
	base := template.Must(template.New("layout.html").Funcs(funcs).ParseFS(webFS, "templates/layout.html", "templates/_*.html"))
	pages, err := fs.Glob(webFS, "templates/*.html")
	if err != nil {
		panic("web: cannot list templates")
	}
	out := map[string]*template.Template{}
	for _, p := range pages {
		name := strings.TrimSuffix(path.Base(p), ".html")
		if name == "layout" || strings.HasPrefix(name, "_") {
			continue
		}
		t := template.Must(template.Must(base.Clone()).ParseFS(webFS, p))
		out[name] = t
	}
	return out
})

func (s *Server) newPage(_ *http.Request, c *Ctx, title string) page {
	p := page{Title: title, CSS: assetURL("style.css"), Logo: assetURL("security-goblin.svg")}
	if c != nil && c.Session != nil {
		p.User, p.Role, p.CSRF = c.Session.User, c.Session.Role, c.Session.CSRF
		p.IsAdmin = c.Session.Role == "admin"
	}
	return p
}

// render executes a page into a buffer first, so a template error never
// sends half a page.
func (s *Server) render(w http.ResponseWriter, _ *http.Request, status int, name string, p page) {
	t := templates()[name]
	if t == nil {
		plain(w, http.StatusInternalServerError, "page not found")
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout.html", p); err != nil {
		s.log.Error("rendering a page failed", "page", name)
		plain(w, http.StatusInternalServerError, "the page could not be shown")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// message shows a page with a title and one fixed message.
func (s *Server) message(w http.ResponseWriter, r *http.Request, status int, title, msg string) {
	p := s.newPage(r, nil, title)
	p.Error = msg
	s.render(w, r, status, "message", p)
}
