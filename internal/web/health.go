package web

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/auth"
)

// Health endpoints.
//
// GET /healthz is liveness only: the process is up and serves HTTP. It
// says nothing about detection and stays "ok" while the engine is full,
// stopped or refusing writes after a failed integrity check.
//
// GET /healthz/detection is the deep check behind "aegis healthcheck
// --detection". It answers 200 {"status":"ok"} only while the detection
// engine reports ok, otherwise 503 with exactly one of the words in
// detectionWords. It never carries a reason, a count or anything else. It
// answers only a caller that (a) sends the per-boot health token in the
// Aegis-Health-Token header and (b) is on this machine (a loopback peer,
// or a peer whose address is the listener's own address), is not a listed
// reverse proxy and sent no header a proxy adds. Anyone else gets 404, as
// for a route that does not exist.
//
// The token is why (a) exists: a same-host proxy or tunnel that adds no
// forwarding header (nginx's default proxy_pass, HAProxy in TCP mode,
// stunnel, ssh -L, some tunnel agents) makes every network caller look like
// a loopback peer, so "this machine" alone cannot be told from "anyone the
// proxy serves". New writes a fresh random token to <data>/health-token
// (0600) on every start; "aegis healthcheck --detection" reads it, so only
// the service user (or root) can ask, which is the same set of people who
// can already read the database. Without a data directory, or when the
// file cannot be written, the route always answers 404 (fail closed).

// detectionWords is the whole vocabulary of /healthz/detection. An engine
// state outside it (starting, unknown, a newer engine's word) reads
// "degraded": not ok, and nothing more.
var detectionWords = map[string]bool{"ok": true, "degraded": true, "full": true, "stopped": true}

// detectionWord maps an engine state to the fixed vocabulary. No status
// provider reads "degraded", never "ok".
func detectionWord(state string, known bool) string {
	if known && detectionWords[state] {
		return state
	}
	return "degraded"
}

// HealthTokenHeader carries the per-boot health token.
const HealthTokenHeader = "Aegis-Health-Token"

// healthTokenBytes is the token's entropy (256 bits).
const healthTokenBytes = 32

// maxHealthTokenFile bounds the token file read.
const maxHealthTokenFile = 128

// HealthTokenPath is where the per-boot health token is kept.
func HealthTokenPath(dataDir string) string { return filepath.Join(dataDir, "health-token") }

// ReadHealthToken reads the health token the running server wrote to
// dataDir (for "aegis healthcheck --detection"). The file must be a small
// regular file (a final symlink is not followed) holding one token.
func ReadHealthToken(dataDir string) (string, error) {
	if dataDir == "" {
		return "", errors.New("no data directory")
	}
	path := HealthTokenPath(dataDir)
	b, err := readSmallFile(path, maxHealthTokenFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("no health token file at %s: is the server running, and is AEGIS_DATA_DIR set to its data directory?", path)
	case err != nil:
		return "", fmt.Errorf("cannot read the health token file %s (run as the service user, with AEGIS_DATA_DIR set to the server's data directory)", path)
	}
	tok := strings.TrimSuffix(string(b), "\n")
	if !validHealthToken(tok) {
		return "", errors.New("the health token file is not valid")
	}
	return tok, nil
}

// validHealthToken accepts exactly what auth.Token(healthTokenBytes) makes.
func validHealthToken(t string) bool {
	if len(t) != 43 { // base64 raw URL of 32 bytes
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// publishHealthToken makes a fresh token and writes it to the data
// directory. On any failure the token stays empty and the detection check
// answers 404.
func (s *Server) publishHealthToken() {
	if s.cfg.DataDir == "" {
		return
	}
	tok := auth.Token(healthTokenBytes)
	if err := writeFileAtomic(HealthTokenPath(s.cfg.DataDir), []byte(tok+"\n")); err != nil {
		s.log.Warn("cannot write the health token file; the detection health check is off until the next start", "path", HealthTokenPath(s.cfg.DataDir))
		return
	}
	s.healthToken = tok
}

// removeHealthToken removes the token file when it still holds this
// process's token (a newer process may have replaced it).
func (s *Server) removeHealthToken() {
	if s.healthToken == "" || s.cfg.DataDir == "" {
		return
	}
	path := HealthTokenPath(s.cfg.DataDir)
	b, err := readSmallFile(path, maxHealthTokenFile)
	if err == nil && auth.Equal(string(b), s.healthToken+"\n") {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.log.Warn("cannot remove the health token file", "path", path)
		}
	}
}

// healthTokenOK reports a request carrying this process's health token.
func (s *Server) healthTokenOK(r *http.Request) bool {
	vals := r.Header.Values(HealthTokenHeader)
	return s.healthToken != "" && len(vals) == 1 && auth.Equal(vals[0], s.healthToken)
}

func (s *Server) healthzDetection(w http.ResponseWriter, r *http.Request, _ *Ctx) {
	if !s.healthTokenOK(r) || !s.sameMachine(r) {
		http.NotFound(w, r)
		return
	}
	word := "degraded"
	if s.status != nil {
		word = detectionWord(s.status.EngineStatus().State, true)
	}
	w.Header().Set("Content-Type", "application/json")
	code := http.StatusOK
	if word != "ok" {
		code = http.StatusServiceUnavailable
	}
	w.WriteHeader(code)
	_, _ = w.Write([]byte(`{"status":"` + word + `"}` + "\n"))
}

// sameMachine reports a request from this machine that no proxy relayed:
// the peer is a loopback address or the listener's own address, it is not
// a listed reverse proxy, and no header that proxies add is present.
func (s *Server) sameMachine(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	peer := ap.Addr().Unmap().WithZone("")
	if s.trusted(peer) || forwarded(r.Header) {
		return false
	}
	if peer.IsLoopback() {
		return true
	}
	a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok || a == nil {
		return false
	}
	lp, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return false
	}
	local := lp.Addr().Unmap().WithZone("")
	return local.IsValid() && !local.IsUnspecified() && local == peer
}
