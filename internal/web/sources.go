package web

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/UnixDaemon12/security-goblin/internal/auth"
	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse/all"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Source pages: everyone signed in sees the list with freshness and
// counters; admins create, change, delete and rotate tokens, each after
// re-entering their password, and every change is audited and followed by
// Hooks.SourcesChanged so intake reloads.

const (
	maxAllowCIDRs   = 256
	maxParsers      = 16
	maxExpectedMins = 7 * 24 * 60
	maxFilePath     = 1024
	// SourceTokenPrefix starts every HTTP ingest token.
	SourceTokenPrefix = "sgi_"
)

var sourceTypes = []store.SourceType{store.SourceSyslogUDP, store.SourceSyslogTCP, store.SourceSyslogTLS, store.SourceHTTP, store.SourceFile}

func validSourceType(t store.SourceType) bool { return slices.Contains(sourceTypes, t) }

// NewSourceToken returns a fresh HTTP ingest token (32 random bytes) and
// the SHA-256 that is stored. The plaintext is shown once.
func NewSourceToken() (plaintext string, hash [32]byte) {
	plaintext = SourceTokenPrefix + auth.Token(32)
	return plaintext, sha256.Sum256([]byte(plaintext))
}

// presetNames is the preset list in a fixed order.
func presetNames() []string {
	out := make([]string, 0, len(all.Presets))
	for k := range all.Presets {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// knownParsers lists every registered parser name.
var knownParsers = sync.OnceValue(func() []string {
	names := slices.Clone(all.Default().Names())
	slices.Sort(names)
	return names
})

// sourceInput is the source form as typed, for refilling it after an error.
type sourceInput struct {
	ID         string
	Name       string
	Type       string
	Preset     string // a preset name or "custom"
	Parsers    string // custom ordered list, comma or space separated
	AllowCIDRs string
	CertPin    string
	FilePath   string
	Expected   string // minutes
	Enabled    bool
}

func inputOf(s store.Source) sourceInput {
	in := sourceInput{ID: s.ID, Name: s.Name, Type: string(s.Type), Parsers: strings.Join(s.Parsers, ", "),
		AllowCIDRs: strings.Join(s.AllowCIDRs, "\n"), CertPin: s.ClientCertSHA256, FilePath: s.FilePath, Enabled: s.Enabled,
		Expected: strconv.Itoa(int(s.ExpectedEvery / time.Minute)), Preset: "custom"}
	for _, name := range presetNames() {
		if slices.Equal(all.Presets[name], s.Parsers) {
			in.Preset = name
			break
		}
	}
	return in
}

func fieldsOf(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

// displayName accepts 0..128 bytes of valid UTF-8 with no hidden runes.
func displayName(v string) bool {
	if len(v) > 128 || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if isHidden(r) {
			return false
		}
	}
	return true
}

// parseCIDRs reads an allow list: addresses or prefixes, stored masked; a
// single address becomes a host prefix. Prefixes that match every address
// (/0) are refused: name your senders.
func parseCIDRs(v string) ([]string, string) {
	var out []string
	for _, f := range fieldsOf(v) {
		var p netip.Prefix
		if strings.Contains(f, "/") {
			pp, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, "Each allowed sender must be an address or CIDR prefix, such as 192.0.2.10 or 192.0.2.0/24."
			}
			if pp.Addr().Is4In6() && pp.Bits() >= 96 {
				pp = netip.PrefixFrom(pp.Addr().Unmap(), pp.Bits()-96)
			}
			p = pp.Masked()
		} else {
			a, err := netip.ParseAddr(f)
			if err != nil || a.Zone() != "" {
				return nil, "Each allowed sender must be an address or CIDR prefix, such as 192.0.2.10 or 192.0.2.0/24."
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Bits() == 0 {
			return nil, "An allowed sender of /0 would accept every address. List your senders' addresses or networks instead."
		}
		if s := p.String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
		if len(out) > maxAllowCIDRs {
			return nil, "At most 256 allowed senders."
		}
	}
	return out, ""
}

// parseCertPin accepts 64 hex digits, optionally colon-separated pairs, and
// stores lower-case hex.
func parseCertPin(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if len(v) == 95 {
		var b strings.Builder
		for i := 0; i < len(v); i++ {
			if i%3 == 2 {
				if v[i] != ':' {
					return "", false
				}
				continue
			}
			b.WriteByte(v[i])
		}
		v = b.String()
	}
	if len(v) != 64 {
		return "", false
	}
	for i := 0; i < len(v); i++ {
		if !(v[i] >= '0' && v[i] <= '9' || v[i] >= 'a' && v[i] <= 'f') {
			return "", false
		}
	}
	return v, true
}

// parseFilePath accepts an absolute, already-clean path of plain characters.
func parseFilePath(v string) (string, bool) {
	if len(v) < 2 || len(v) > maxFilePath || !utf8.ValidString(v) || !filepath.IsAbs(v) || filepath.Clean(v) != v {
		return "", false
	}
	for _, r := range v {
		if isHidden(r) {
			return "", false
		}
	}
	for _, root := range deniedFileRoots {
		if v == root || strings.HasPrefix(v, root+"/") {
			return "", false
		}
	}
	return v, true
}

// ParseSourceForm validates the source form. On create the id comes from
// the form; on update it must equal existing.ID and the type may not
// change. It returns the source to store (TokenHash and Created are the
// caller's), what to refill the form with, and an error message ("" = ok).
func ParseSourceForm(form map[string][]string, existing *store.Source) (store.Source, sourceInput, string) {
	var in sourceInput
	get := func(k string) string { v, _ := single(form, k); return strings.TrimSpace(v) }
	in.ID, in.Name, in.Type, in.Preset = get("id"), get("name"), get("type"), get("preset")
	in.Parsers, in.AllowCIDRs, in.CertPin, in.FilePath, in.Expected = get("parsers"), get("allow"), get("cert_pin"), get("file_path"), get("expected_minutes")
	in.Enabled = get("enabled") == "1"
	src := store.Source{ID: in.ID, Name: in.Name, Type: store.SourceType(in.Type), Enabled: in.Enabled}
	if existing != nil {
		in.ID, src.ID = existing.ID, existing.ID
		if string(existing.Type) != in.Type {
			return src, in, "The type of a source cannot change. Delete it and add a new one instead."
		}
	}
	if !event.ValidID(src.ID) {
		return src, in, "Choose an id of 1 to 64 letters, digits, dots, dashes, underscores or colons."
	}
	if !displayName(src.Name) {
		return src, in, "Keep the name under 128 characters, with no control characters."
	}
	if src.Name == "" {
		src.Name = src.ID
	}
	if !validSourceType(src.Type) {
		return src, in, "Choose a source type."
	}
	if in.Preset == "custom" {
		names := fieldsOf(in.Parsers)
		if len(names) == 0 || len(names) > maxParsers {
			return src, in, "List 1 to 16 parsers in the order to try them."
		}
		for _, n := range names {
			if !slices.Contains(knownParsers(), n) {
				return src, in, "One of the parsers is not known. Choose from the list shown below the field."
			}
			if slices.Contains(src.Parsers, n) {
				return src, in, "A parser is listed twice."
			}
			src.Parsers = append(src.Parsers, n)
		}
	} else {
		p, ok := all.Preset(in.Preset)
		if !ok {
			return src, in, "Choose a preset, or custom."
		}
		src.Parsers = p
	}
	switch src.Type {
	case store.SourceSyslogUDP, store.SourceSyslogTCP, store.SourceSyslogTLS:
		cidrs, msg := parseCIDRs(in.AllowCIDRs)
		if msg != "" {
			return src, in, msg
		}
		src.AllowCIDRs = cidrs
	default:
		if in.AllowCIDRs != "" {
			return src, in, "Allowed senders apply to syslog sources only."
		}
	}
	if in.CertPin != "" {
		if src.Type != store.SourceSyslogTLS {
			return src, in, "A client certificate pin applies to syslog over TLS only."
		}
		pin, ok := parseCertPin(in.CertPin)
		if !ok {
			return src, in, "The certificate pin must be the SHA-256 fingerprint: 64 hex digits."
		}
		src.ClientCertSHA256 = pin
	}
	if src.Type == store.SourceFile {
		p, ok := parseFilePath(in.FilePath)
		if !ok {
			return src, in, "Give the log file's full path, such as /var/log/auth.log, with no . or .. parts."
		}
		src.FilePath = p
	} else if in.FilePath != "" {
		return src, in, "A file path applies to file sources only."
	}
	if in.Expected != "" {
		n, err := strconv.Atoi(in.Expected)
		if err != nil || n < 0 || n > maxExpectedMins || len(in.Expected) > 5 {
			return src, in, "The expected interval is a number of minutes from 0 (not set) to 10080 (a week)."
		}
		src.ExpectedEvery = time.Duration(n) * time.Minute
	}
	return src, in, ""
}

// ---- listeners ----

// Listeners says which syslog listeners the running server has (set by the
// serve command from AEGIS_SYSLOG_UDP, _TCP and _TLS; each listener that
// is configured runs, or the server does not start).
type Listeners struct {
	Known         bool // false: not reported (no warning is shown)
	UDP, TCP, TLS bool
}

// unservedEnv names the variable that turns on the listener for t when
// the server reports that none runs for it, or "" when t is served (or
// needs no listener, or nothing is known).
func (l Listeners) unservedEnv(t store.SourceType) string {
	if !l.Known {
		return ""
	}
	switch {
	case t == store.SourceSyslogUDP && !l.UDP:
		return "AEGIS_SYSLOG_UDP"
	case t == store.SourceSyslogTCP && !l.TCP:
		return "AEGIS_SYSLOG_TCP"
	case t == store.SourceSyslogTLS && !l.TLS:
		return "AEGIS_SYSLOG_TLS"
	}
	return ""
}

// unservedSource is an enabled source that cannot receive anything
// because its transport has no listener.
type unservedSource struct {
	ID, Type, Env string
	TLS           bool // the TLS listener also needs a certificate
}

// ---- pages ----

type sourcesData struct {
	Rows         []coverageRow
	Summary      coverageSummary
	Unconfigured []store.SourceStats
	Unserved     []unservedSource
}

func (s *Server) sourcesPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	srcs, err := s.st.ListSources(ctx)
	if err != nil {
		s.messageFor(w, r, c, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	stats, err := s.st.SourceStats(ctx)
	if err != nil {
		s.messageFor(w, r, c, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	rows, sum := buildCoverage(srcs, stats, s.now())
	d := sourcesData{Rows: rows, Summary: sum}
	for _, src := range srcs {
		if env := s.listeners.unservedEnv(src.Type); src.Enabled && env != "" {
			d.Unserved = append(d.Unserved, unservedSource{ID: src.ID, Type: string(src.Type), Env: env, TLS: src.Type == store.SourceSyslogTLS})
		}
	}
	for _, st := range stats {
		if !slices.ContainsFunc(srcs, func(x store.Source) bool { return x.ID == st.Source }) {
			d.Unconfigured = append(d.Unconfigured, st)
		}
	}
	p := s.newPage(r, c, "Sources")
	p.Nav, p.Data = "sources", d
	switch v := r.URL.Query()["done"]; {
	case len(v) != 1:
	case v[0] == "saved":
		p.Notice = "The source was saved."
	case v[0] == "deleted":
		p.Notice = "The source was deleted. Its stored events stay until retention removes them."
	case v[0] == "reload":
		p.Notice = "The change was saved, but the running intake did not confirm a reload. Restart Security Goblin to be sure it applies."
	}
	s.render(w, r, http.StatusOK, "sources", p)
}

type sourceFormData struct {
	Editing    bool
	In         sourceInput
	Types      []store.SourceType
	Presets    []string
	PresetList map[string][]string
	Parsers    []string
	Help       []helpSnippet
	Token      string // plaintext HTTP token, shown once
	Stats      *coverageRow
	// UnservedEnv is set when this source is enabled but its transport
	// has no listener: the variable that turns one on.
	UnservedEnv string
	UnservedTLS bool // the TLS listener also needs a certificate
}

func (s *Server) sourceForm(w http.ResponseWriter, r *http.Request, c *Ctx, status int, editing bool, in sourceInput, errMsg, notice, token string) {
	d := sourceFormData{Editing: editing, In: in, Types: sourceTypes, Presets: presetNames(), PresetList: all.Presets,
		Parsers: knownParsers(), Token: token}
	d.Help = helpFor(store.SourceType(in.Type), in.Preset)
	// The notice names the chosen type. The blank new-source form has no
	// chosen type yet (only the select's default), so it shows none there.
	if in.Enabled && (editing || r.Method != http.MethodGet) {
		d.UnservedEnv = s.listeners.unservedEnv(store.SourceType(in.Type))
		d.UnservedTLS = store.SourceType(in.Type) == store.SourceSyslogTLS
	}
	title := "New source"
	if editing {
		title = "Source " + in.ID
	}
	p := s.newPage(r, c, title)
	p.Nav, p.Data, p.Error, p.Notice = "sources", d, errMsg, notice
	s.render(w, r, status, "source", p)
}

func (s *Server) sourceNewPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	s.sourceForm(w, r, c, http.StatusOK, false, sourceInput{Type: string(store.SourceSyslogUDP), Preset: "linux", Enabled: true, Expected: "60"}, "", "", "")
}

// sourceID reads the "id" query parameter of the edit page.
func sourceIDParam(r *http.Request) (string, bool) {
	vs := r.URL.Query()["id"]
	if len(vs) != 1 || !event.ValidID(vs[0]) {
		return "", false
	}
	return vs[0], true
}

func (s *Server) sourceEditPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	id, ok := sourceIDParam(r)
	if !ok {
		s.messageFor(w, r, c, http.StatusNotFound, "Source", "There is no such source.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	src, err := s.st.GetSource(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.messageFor(w, r, c, http.StatusNotFound, "Source", "There is no such source.")
		return
	case err != nil:
		s.messageFor(w, r, c, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	s.sourceForm(w, r, c, http.StatusOK, true, inputOf(src), "", "", "")
}

// sourcesChanged runs the reload hook and reports whether it confirmed.
func (s *Server) sourcesChanged(r *http.Request) bool {
	if s.hooks.SourcesChanged == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
	defer cancel()
	if err := s.hooks.SourcesChanged(ctx); err != nil {
		s.log.Warn("reloading sources after a change failed")
		return false
	}
	return true
}

func (s *Server) afterSourceChange(w http.ResponseWriter, r *http.Request, done string) {
	if !s.sourcesChanged(r) {
		done = "reload"
	}
	http.Redirect(w, r, "/sources?done="+done, http.StatusSeeOther)
}

func (s *Server) sourceCreatePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	src, in, msg := ParseSourceForm(c.Form, nil)
	fail := func(status int, m string) { s.sourceForm(w, r, c, status, false, in, m, "", "") }
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	if msg != "" {
		fail(http.StatusBadRequest, msg)
		return
	}
	token := ""
	if src.Type == store.SourceHTTP {
		var hash [32]byte
		token, hash = NewSourceToken()
		src.TokenHash = hash[:]
	}
	release, held := s.holdActor(w, r, c, fail)
	if !held {
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	switch _, err := s.st.GetSource(ctx, src.ID); {
	case err == nil:
		fail(http.StatusConflict, "A source with that id exists already.")
		return
	case !errors.Is(err, store.ErrNotFound):
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	err := s.st.PutSource(ctx, src)
	release()
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			fail(http.StatusBadRequest, "The store refused this source as invalid.")
		} else {
			fail(http.StatusServiceUnavailable, msgStore)
		}
		return
	}
	s.audit(r, c.Session.User, c.Addr, "source.create", src.ID, string(src.Type))
	reloaded := s.sourcesChanged(r)
	if token != "" {
		notice := "The source was saved."
		if !reloaded {
			notice = "The source was saved, but the running intake did not confirm a reload. Restart Security Goblin to be sure it applies."
		}
		s.sourceForm(w, r, c, http.StatusOK, true, inputOf(src), "", notice, token)
		return
	}
	done := "saved"
	if !reloaded {
		done = "reload"
	}
	http.Redirect(w, r, "/sources?done="+done, http.StatusSeeOther)
}

// loadForChange re-authenticates, then loads the source named by the form's
// id field. ok false means the response was written.
func (s *Server) loadForChange(w http.ResponseWriter, r *http.Request, c *Ctx, fail func(int, string)) (store.Source, bool) {
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return store.Source{}, false
	}
	id, ok := single(c.Form, "id")
	if !ok || !event.ValidID(id) {
		fail(http.StatusBadRequest, "Choose a source.")
		return store.Source{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	src, err := s.st.GetSource(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.messageFor(w, r, c, http.StatusNotFound, "Source", "There is no such source.")
		return store.Source{}, false
	case err != nil:
		fail(http.StatusServiceUnavailable, msgStore)
		return store.Source{}, false
	}
	return src, true
}

func (s *Server) sourceUpdatePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	_, in, _ := ParseSourceForm(c.Form, nil) // what to refill the form with
	fail := func(status int, m string) { s.sourceForm(w, r, c, status, true, in, m, "", "") }
	old, ok := s.loadForChange(w, r, c, fail)
	if !ok {
		return
	}
	src, in, msg := ParseSourceForm(c.Form, &old)
	if msg != "" {
		fail(http.StatusBadRequest, msg)
		return
	}
	src.TokenHash = old.TokenHash
	src.Created = old.Created
	release, held := s.holdActor(w, r, c, fail)
	if !held {
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	err := s.st.PutSource(ctx, src)
	release()
	if err != nil {
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "source.update", src.ID, string(src.Type))
	s.afterSourceChange(w, r, "saved")
}

func (s *Server) sourceDeletePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	var old store.Source
	fail := func(status int, m string) {
		if old.ID == "" {
			s.messageFor(w, r, c, status, "Source", m)
			return
		}
		s.sourceForm(w, r, c, status, true, inputOf(old), m, "", "")
	}
	old, ok := s.loadForChange(w, r, c, fail)
	if !ok {
		return
	}
	if v, _ := single(c.Form, "confirm"); v != old.ID {
		fail(http.StatusBadRequest, "Type the source's id to confirm the delete.")
		return
	}
	release, held := s.holdActor(w, r, c, fail)
	if !held {
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	err := s.st.DeleteSource(ctx, old.ID)
	release()
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "source.delete", old.ID, string(old.Type))
	s.afterSourceChange(w, r, "deleted")
}

func (s *Server) sourceRotatePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	var old store.Source
	fail := func(status int, m string) {
		if old.ID == "" {
			s.messageFor(w, r, c, status, "Source", m)
			return
		}
		s.sourceForm(w, r, c, status, true, inputOf(old), m, "", "")
	}
	old, ok := s.loadForChange(w, r, c, fail)
	if !ok {
		return
	}
	if old.Type != store.SourceHTTP {
		fail(http.StatusBadRequest, "Only HTTP sources have a token.")
		return
	}
	token, hash := NewSourceToken()
	old.TokenHash = hash[:]
	release, held := s.holdActor(w, r, c, fail)
	if !held {
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	err := s.st.PutSource(ctx, old)
	release()
	if err != nil {
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	s.audit(r, c.Session.User, c.Addr, "source.token_rotate", old.ID, "")
	notice := "A new token was made. The old one stops working once intake reloads."
	if !s.sourcesChanged(r) {
		notice = "A new token was made, but the running intake did not confirm a reload. Restart Security Goblin so the old token stops working."
	}
	s.sourceForm(w, r, c, http.StatusOK, true, inputOf(old), "", notice, token)
}

// ---- how to send logs ----

type helpSnippet struct {
	Title string
	Steps []string
	Code  string
}

// rsyslog help steps shared by the syslog transports (RCF-5): send only
// sign-in and account messages, in RFC 5424, which carries the year and
// the time zone. The file name and the TLS paths match the source guides
// (docs/sources/linux.md and proxmox.md).
const (
	rsyslogConf         = "/etc/rsyslog.d/60-security-goblin.conf"
	rsyslogCAFile       = "/etc/ssl/security-goblin-ca.pem"
	rsyslogCreateStep   = "Create " + rsyslogConf + " with the line below (sign-in and account messages only), then restart rsyslog."
	rsyslogTemplateStep = "The template sends RFC 5424, which carries the year and time zone; without it rsyslog sends local time with no zone, which Security Goblin reads as UTC."
	rsyslogPeerStep     = "Replace <certificate-name> with the name in Security Goblin's certificate (StreamDriverPermittedPeers is checked against the certificate, not the address you connect to)."
)

// rsyslogTLSGlobal is the TLS help's global() line, as in
// docs/sources/linux.md. It sets only the CA: the action's own
// StreamDriver="gtls" selects TLS for that action (rsyslog's omfwd
// StreamDriver parameter), so a global default driver is not needed.
const rsyslogTLSGlobal = "global(DefaultNetstreamDriverCAFile=\"" + rsyslogCAFile + "\")\n"

// rsyslogQueueFile is the action queue's file name for transport t, as in
// the source guides.
func rsyslogQueueFile(t store.SourceType) string {
	switch t {
	case store.SourceSyslogTLS:
		return "security-goblin-tls"
	case store.SourceSyslogUDP:
		return "security-goblin-udp"
	}
	return "security-goblin"
}

// rsyslogAction is an omfwd action() for transport t whose "action(" starts
// at column len(ind), laid out with the options in the source guides'
// order. The queue keeps messages while Security Goblin is down.
func rsyslogAction(t store.SourceType, ind string) string {
	c := "\n" + ind + "       "
	a := "action(type=\"omfwd\" target=\"<security-goblin>\" port=\"<port>\""
	if t == store.SourceSyslogUDP {
		a += c + "protocol=\"udp\""
	} else {
		a += c + "protocol=\"tcp\" TCP_Framing=\"octet-counted\""
	}
	if t == store.SourceSyslogTLS {
		a += c + "StreamDriver=\"gtls\" StreamDriverMode=\"1\"" +
			c + "StreamDriverAuthMode=\"x509/name\"" +
			c + "StreamDriverPermittedPeers=\"<certificate-name>\""
	}
	return a + c + "template=\"RSYSLOG_SyslogProtocol23Format\"" +
		c + "queue.type=\"LinkedList\" queue.size=\"10000\"" +
		c + "queue.filename=\"" + rsyslogQueueFile(t) + "\"" +
		c + "action.resumeRetryCount=\"-1\")"
}

// rsyslogSelector is the selector that starts the Linux guide's action
// lines; the action's options line up under "action(".
const rsyslogSelector = "auth,authpriv.*  "

// helpFor returns setup notes for a source type and preset. Addresses are
// placeholders: <security-goblin> is this server's address and <port> the
// listener's port for the type.
func helpFor(t store.SourceType, preset string) []helpSnippet {
	var out []helpSnippet
	switch t {
	case store.SourceSyslogUDP:
		out = append(out, helpSnippet{Title: "rsyslog (Linux)", Steps: []string{rsyslogCreateStep, rsyslogTemplateStep,
			"UDP is unauthenticated and can lose lines: Security Goblin accepts it only from the allowed senders above.",
			"UDP cannot tell when Security Goblin is down, so lines sent then are lost: to keep them, use TCP with the queued action() form in the Linux source guide (docs/sources/linux.md)."},
			Code: "auth,authpriv.* @<security-goblin>:<port>;RSYSLOG_SyslogProtocol23Format"})
	case store.SourceSyslogTCP:
		out = append(out, helpSnippet{Title: "rsyslog (Linux)", Steps: []string{rsyslogCreateStep, rsyslogTemplateStep,
			"Plain TCP is not encrypted; prefer syslog over TLS across untrusted networks.",
			"This short line keeps nothing while Security Goblin is down: to keep messages then, use the queued action() form in the Linux source guide (docs/sources/linux.md)."},
			Code: "auth,authpriv.* @@<security-goblin>:<port>;RSYSLOG_SyslogProtocol23Format"})
	case store.SourceSyslogTLS:
		out = append(out, helpSnippet{Title: "rsyslog over TLS (Linux)", Steps: []string{"Install rsyslog-gnutls, copy the CA that signed Security Goblin's certificate to " + rsyslogCAFile + " on the sender, then create " + rsyslogConf + " with the lines below (sign-in and account messages only) and restart rsyslog.",
			rsyslogPeerStep, rsyslogTemplateStep,
			"With a client certificate pin, only a sender presenting that certificate is accepted."},
			Code: rsyslogTLSGlobal + rsyslogSelector + rsyslogAction(store.SourceSyslogTLS, strings.Repeat(" ", len(rsyslogSelector)))})
	case store.SourceHTTP:
		out = append(out, helpSnippet{Title: "HTTP ingest", Steps: []string{"Send syslog lines, one per line, as text/plain (or NDJSON objects {\"line\": \"...\"} as application/x-ndjson).",
			"The token identifies this source. Keep it secret; rotate it here if it leaks."},
			Code: "curl --fail -H \"Authorization: Bearer <token>\" -H \"Content-Type: text/plain\" \\\n     --data-binary @lines.log https://<security-goblin>/api/v1/ingest"})
	case store.SourceFile:
		out = append(out, helpSnippet{Title: "Local file", Steps: []string{"Security Goblin reads this file directly on this machine. It must be readable by the service user and must not be a symbolic link.",
			"Rotated files are followed by name; lines written while Security Goblin is stopped are read on start."}})
	}
	if t == store.SourceFile || t == store.SourceHTTP {
		return out
	}
	switch preset {
	case "pfsense":
		out = append(out, helpSnippet{Title: "pfSense", Steps: []string{"Status > System Logs > Settings: enable Remote Logging.",
			"Remote log servers: <security-goblin>:<port>. Remote Syslog Contents: Firewall Events and System Events (for web GUI sign-ins).",
			"pfSense sends syslog over UDP by default."}})
	case "opnsense":
		out = append(out, helpSnippet{Title: "OPNsense", Steps: []string{"System > Settings > Logging > Remote: add a destination.",
			"Transport matching this source's type, applications: filter (firewall) and audit (sign-ins), hostname <security-goblin>, port <port>."}})
	case "unifi":
		out = append(out, helpSnippet{Title: "UniFi Network", Steps: []string{"In UniFi Network 9.x, open Settings and find Activity Logging (the menu moves between releases).",
			"Choose SIEM Server, enter <security-goblin> and <port>. Security Goblin reads the CEF format it sends."}})
	case "proxmox":
		// Proxmox needs its pve* daemons (web UI sign-ins, tasks, access
		// changes) as well as auth and authpriv, as in docs/sources/proxmox.md.
		code := "if ($programname startswith \"pve\" or $programname == \"sshd\"\n" +
			"    or $syslogfacility-text == \"auth\" or $syslogfacility-text == \"authpriv\") then {\n" +
			"    " + rsyslogAction(t, "    ") + "\n}"
		if t == store.SourceSyslogTLS {
			code = rsyslogTLSGlobal + code
		}
		out = append(out, helpSnippet{Title: "Proxmox VE", Steps: []string{"Proxmox VE logs to journald; install rsyslog on each node (apt install rsyslog).",
			"Use these lines in " + rsyslogConf + " instead of the line above: they also forward the Proxmox daemons (pvedaemon, pveproxy and the task log), which carry web UI sign-ins, tasks and permission changes. Then restart rsyslog."},
			Code: code})
	case "linux":
		out = append(out, helpSnippet{Title: "What is read", Steps: []string{"sshd, sudo and account changes (useradd, usermod, passwd). Other lines are counted as unsupported, never guessed."}})
	}
	return out
}
