package intake

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"
)

// HTTP ingest defaults.
const (
	DefaultHTTPMaxBody  = 1 << 20 // 1 MiB
	DefaultHTTPMaxLines = 1000
	DefaultHTTPRate     = 10.0 // requests per second per token
	DefaultHTTPBurst    = 20
)

// HTTPIngestConfig configures the HTTP ingest handler.
type HTTPIngestConfig struct {
	Common
	MaxBodyBytes int64   // default 1 MiB
	MaxLines     int     // non-empty lines per request; default 1000
	RatePerSec   float64 // token-bucket refill per token (source); 0 = default, < 0 = unlimited
	Burst        int     // bucket size; default 20
}

// HTTPIngest is an http.Handler for POST /api/v1/ingest (the web layer
// mounts it and is responsible for TLS and the route table).
//
// Authentication is "Authorization: Bearer <token>" looked up with
// Routes.ByToken; the token identifies the source. Bodies are either
// text/plain (one syslog line per LF) or application/x-ndjson (one
// {"line":"..."} object per LF, strictly: exactly one key "line" with a
// string value, valid UTF-8, no CR/LF inside the value, nothing else).
//
// Responses never echo input:
//   - 200 {"accepted":n,"dropped":n,"oversize":n}
//   - 400 malformed NDJSON (nothing accepted), 401 bad/missing token (counted
//     CountRefused with source ""; the web layer answers 429 instead once an
//     address has sent too many bad tokens, see Authenticated), 405 not POST, 413 body over MaxBodyBytes
//     or more than MaxLines lines (nothing accepted), 415 other content
//     types, 429 rate limited (counted CountRefused for the source) or sink
//     full for every line of the request (counts in the body).
//
// What is NOT guaranteed: a 200 means the lines were queued, not stored.
// Lines in one request are offered in order but are not atomic: some may be
// accepted and others dropped when the queue fills. The rate limit is per
// source token, in requests; it is not a byte-rate limit.
type HTTPIngest struct {
	base
	maxBody  int64
	maxLines int
	rate     float64
	burst    float64

	mu      sync.Mutex
	buckets map[string]*bucket
	pool    sync.Pool
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewHTTPIngest validates cfg and returns the handler.
func NewHTTPIngest(cfg HTTPIngestConfig) (*HTTPIngest, error) {
	b, err := newBase(cfg.Common)
	if err != nil {
		return nil, err
	}
	h := &HTTPIngest{base: b, maxBody: cfg.MaxBodyBytes, maxLines: cfg.MaxLines, rate: cfg.RatePerSec,
		burst: float64(cfg.Burst), buckets: make(map[string]*bucket)}
	if h.maxBody <= 0 {
		h.maxBody = DefaultHTTPMaxBody
	}
	if h.maxLines <= 0 {
		h.maxLines = DefaultHTTPMaxLines
	}
	if h.rate == 0 {
		h.rate = DefaultHTTPRate
	}
	if h.burst <= 0 {
		h.burst = DefaultHTTPBurst
	}
	h.pool.New = func() any { return new(bytes.Buffer) }
	return h, nil
}

func writeJSON(w http.ResponseWriter, code int, body string) {
	hd := w.Header()
	hd.Set("Content-Type", "application/json")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

// Fixed response bodies.
const (
	bodyUnauthorized = `{"error":"unauthorized"}`
	bodyMethod       = `{"error":"method not allowed"}`
	bodyTooLarge     = `{"error":"request too large"}`
	bodyMediaType    = `{"error":"unsupported content type"}`
	bodyMalformed    = `{"error":"malformed body"}`
	bodyRateLimited  = `{"error":"rate limited"}`
)

func bearer(v string) (string, bool) {
	const p = "bearer "
	if len(v) <= len(p) || !equalFoldASCII(v[:len(p)], p) {
		return "", false
	}
	tok := v[len(p):]
	for i := 0; i < len(tok); i++ {
		if tok[i] <= ' ' || tok[i] >= 0x7f {
			return "", false
		}
	}
	return tok, true
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

func (h *HTTPIngest) allow(src string) bool {
	if h.rate < 0 {
		return true
	}
	now := h.clock()
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.buckets[src]
	if b == nil {
		b = &bucket{tokens: h.burst, last: now}
		h.buckets[src] = b
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = min(h.burst, b.tokens+el*h.rate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type bodyKind uint8

const (
	kindText bodyKind = iota + 1
	kindNDJSON
)

func contentKind(ct string) bodyKind {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return 0
	}
	switch mt {
	case "text/plain":
		return kindText
	case "application/x-ndjson":
		return kindNDJSON
	}
	return 0
}

// source returns the source r's bearer token belongs to.
func (h *HTTPIngest) source(r *http.Request) (string, bool) {
	tok, ok := bearer(r.Header.Get("Authorization"))
	if !ok {
		return "", false
	}
	return h.routes.Load().ByToken(tok)
}

// Authenticated reports whether r carries a source token that is valid now
// (an in-memory digest lookup, no I/O). The web layer asks before it
// applies its per-address failed-token throttle, so a valid token is never
// slowed by that throttle; ServeHTTP checks the token again itself.
func (h *HTTPIngest) Authenticated(r *http.Request) bool {
	_, ok := h.source(r)
	return ok
}

// CountUnauthenticated counts a request refused for its token before it
// reached ServeHTTP (CountRefused with source "", as ServeHTTP's 401).
func (h *HTTPIngest) CountUnauthenticated() { h.counter.Count("", CountRefused) }

// ServeHTTP implements http.Handler.
func (h *HTTPIngest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, bodyMethod)
		return
	}
	src, ok := h.source(r)
	if !ok {
		h.counter.Count("", CountRefused)
		w.Header().Set("WWW-Authenticate", `Bearer realm="ingest"`)
		writeJSON(w, http.StatusUnauthorized, bodyUnauthorized)
		return
	}
	if !h.allow(src) {
		h.counter.Count(src, CountRefused)
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusTooManyRequests, bodyRateLimited)
		return
	}
	kind := contentKind(r.Header.Get("Content-Type"))
	if kind == 0 {
		writeJSON(w, http.StatusUnsupportedMediaType, bodyMediaType)
		return
	}
	if r.ContentLength > h.maxBody {
		writeJSON(w, http.StatusRequestEntityTooLarge, bodyTooLarge)
		return
	}
	buf := h.pool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= int(h.maxBody)+bytes.MinRead*2 {
			h.pool.Put(buf)
		}
	}()
	if _, err := buf.ReadFrom(io.LimitReader(r.Body, h.maxBody+1)); err != nil {
		writeJSON(w, http.StatusBadRequest, bodyMalformed)
		return
	}
	if int64(buf.Len()) > h.maxBody {
		writeJSON(w, http.StatusRequestEntityTooLarge, bodyTooLarge)
		return
	}

	lines, status := h.split(buf.Bytes(), kind)
	if status != 0 {
		if status == http.StatusBadRequest {
			h.counter.Count(src, CountMalformedFrame)
			writeJSON(w, status, bodyMalformed)
		} else {
			writeJSON(w, status, bodyTooLarge)
		}
		return
	}
	var accepted, dropped, oversize int
	for _, ln := range lines {
		switch h.emit(src, ln) {
		case emitOffered:
			accepted++
		case emitDropped:
			dropped++
		case emitOversize:
			oversize++
		}
	}
	code := http.StatusOK
	if accepted == 0 && dropped > 0 {
		code = http.StatusTooManyRequests
		w.Header().Set("Retry-After", "1")
	}
	writeJSON(w, code, `{"accepted":`+strconv.Itoa(accepted)+`,"dropped":`+strconv.Itoa(dropped)+`,"oversize":`+strconv.Itoa(oversize)+`}`)
}

// split validates the whole body before anything is offered. Non-zero status
// means reject the request.
func (h *HTTPIngest) split(body []byte, kind bodyKind) ([][]byte, int) {
	var out [][]byte
	for len(body) > 0 {
		var ln []byte
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			ln, body = body[:i], body[i+1:]
		} else {
			ln, body = body, nil
		}
		if len(ln) > 0 && ln[len(ln)-1] == '\r' {
			ln = ln[:len(ln)-1]
		}
		if len(ln) == 0 {
			continue
		}
		if len(out) >= h.maxLines {
			return nil, http.StatusRequestEntityTooLarge
		}
		if kind == kindNDJSON {
			v, ok := decodeNDJSONLine(ln)
			if !ok {
				return nil, http.StatusBadRequest
			}
			ln = v
		}
		out = append(out, ln)
	}
	return out, 0
}

// decodeNDJSONLine strictly decodes {"line":"..."}: exactly one key, string
// value, valid UTF-8, no CR or LF in the value, no trailing data.
func decodeNDJSONLine(b []byte) ([]byte, bool) {
	if !utf8.Valid(b) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	if t, err := dec.Token(); err != nil || t != "line" {
		return nil, false
	}
	t, err := dec.Token()
	if err != nil {
		return nil, false
	}
	s, ok := t.(string)
	if !ok {
		return nil, false
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	if len(s) == 0 {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' {
			return nil, false
		}
	}
	return []byte(s), true
}
