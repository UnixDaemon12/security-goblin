package web

// Adapted from Queue Goblin internal/server (setupcode.go, setupPost).

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/auth"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// The one-time setup code. New makes one (128 bits) while no user exists.
// It works for SetupCodeLifetime; SweepSetupCode then replaces it. Once the
// serve command listens, PublishSetupCode writes it to <data>/setup-code
// (0600), where "aegis setup-code" reads it. The code itself is never
// written to the log: log collectors and "docker logs" are often readable
// by more people than the data directory. The log only says that setup is
// waiting and where the code is. Setup completing removes the file.
//
// Not guaranteed: anyone who can read the data directory (or run "aegis
// setup-code" as the service user) during first run can complete setup;
// keep first run short.

// SetupCodeLifetime is how long a setup code works.
const SetupCodeLifetime = 60 * time.Minute

const maxSetupCodeFile = 256

// SetupCodePath is where the setup code is kept in a data directory.
func SetupCodePath(dataDir string) string { return filepath.Join(dataDir, "setup-code") }

// PublishSetupCode writes the current setup code to its file and returns
// it (for tests and callers that show it on their own terminal), or "" once
// setup is over. It logs that setup is waiting and where the code is, never
// the code itself.
func (s *Server) PublishSetupCode() string {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if s.ready.Load() || s.setupCode == "" {
		return ""
	}
	s.published = true
	if s.writeSetupFileLocked() {
		s.log.Info("first run: setup is waiting; open /setup and enter the setup code. Print it with: aegis setup-code",
			"setup_code_file", SetupCodePath(s.cfg.DataDir), "valid_minutes", int(SetupCodeLifetime/time.Minute))
	}
	return s.setupCode
}

// SweepSetupCode replaces an expired code (logging the fresh one once) and
// closes setup once a user exists. It reports whether setup is still open.
func (s *Server) SweepSetupCode() bool {
	open, err := s.setupOpen(context.Background())
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	// Setup may have completed between setupOpen and taking setupMu: ready
	// is set under setupMu before the code is cleared, so it decides.
	if s.ready.Load() {
		s.closeSetupLocked()
		return false
	}
	if err != nil {
		return true
	}
	if !open {
		s.closeSetupLocked()
		return false
	}
	if s.setupCode == "" || !s.now().Before(s.setupMade.Add(SetupCodeLifetime)) {
		s.setupCode, s.setupMade = auth.Token(16), s.now()
		if s.published && s.writeSetupFileLocked() {
			s.log.Info("first run: the setup code was renewed; print the new one with: aegis setup-code",
				"setup_code_file", SetupCodePath(s.cfg.DataDir))
		}
	} else if s.published && s.fileCode != s.setupCode {
		// An earlier write failed: try again, so setup can go on once the
		// data directory is writable.
		if s.writeSetupFileLocked() {
			s.log.Info("first run: the setup code file is written now; print it with: aegis setup-code",
				"setup_code_file", SetupCodePath(s.cfg.DataDir))
		}
	}
	return true
}

// writeSetupFileLocked writes the current code to the setup-code file and
// reports whether it succeeded. Without the file there is no way to read
// the code (it is never logged), so a failure is logged as an error and
// retried by SweepSetupCode.
func (s *Server) writeSetupFileLocked() bool {
	if s.cfg.DataDir == "" {
		s.log.Error("first run: setup is waiting, but there is no data directory to hold the setup code")
		return false
	}
	path := SetupCodePath(s.cfg.DataDir)
	if err := writeFileAtomic(path, []byte(s.setupCode+"\n")); err != nil {
		s.removeOwnSetupFileLocked()
		s.log.Error("first run: cannot write the setup code file; setup cannot be completed until it can be written (retried every 30 seconds)", "setup_code_file", path)
		return false
	}
	s.fileCode = s.setupCode
	return true
}

func (s *Server) closeSetupLocked() {
	s.setupCode = ""
	s.removeOwnSetupFileLocked()
}

// removeOwnSetupFileLocked removes the setup code file when it holds the
// code this process last wrote.
func (s *Server) removeOwnSetupFileLocked() {
	if s.fileCode == "" || s.cfg.DataDir == "" {
		return
	}
	path := SetupCodePath(s.cfg.DataDir)
	b, err := readSmallFile(path, maxSetupCodeFile)
	if err == nil && auth.Equal(string(b), s.fileCode+"\n") {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.log.Warn("cannot remove the setup code file; the code in it no longer works", "path", path)
		}
	}
	clear(b)
	s.fileCode = ""
}

func (s *Server) removeLeftoverSetupFile() {
	if s.cfg.DataDir == "" {
		return
	}
	path := SetupCodePath(s.cfg.DataDir)
	if err := os.Remove(path); err == nil {
		s.log.Info("removed a setup code file left from an earlier run; setup is over", "path", path)
	}
}

// readSmallFile reads a regular file of at most limit bytes without
// following a final symlink and without blocking on a FIFO.
func readSmallFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, errors.New("not a small regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("not a small regular file")
	}
	return b, nil
}

// writeFileAtomic replaces path with data, mode 0600: an exclusive temp file
// in the same directory, fsync, rename, directory fsync.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ---- setup pages ----

func (s *Server) setupPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	switch open, err := s.setupOpen(r.Context()); {
	case err != nil:
		s.message(w, r, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	case !open:
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.setupForm(w, r, http.StatusOK, "")
}

func (s *Server) setupForm(w http.ResponseWriter, r *http.Request, status int, msg string) {
	p := s.newPage(r, nil, "Set up")
	p.CSRF = s.formToken(w, r)
	p.Error = msg
	if msg == "" && !s.sessionsAllowed(r) {
		p.Error = msgHTTPS
	}
	s.render(w, r, status, "setup", p)
}

// setupPost creates the first admin. The guard checked origin, transport and
// form token. Two concurrent setups are serialized under setupMu and the
// user count is read again under it, so exactly one admin is created.
func (s *Server) setupPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	if open, err := s.setupOpen(r.Context()); err != nil {
		s.message(w, r, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	} else if !open {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if ok, wait, first := s.throttle.Begin(c.Addr); !ok {
		if first {
			s.auditAnon(r, c.Addr, "throttle.block", "setup", "")
		}
		retryAfter(w, wait)
		s.setupForm(w, r, http.StatusTooManyRequests, "Too many failed attempts. Try again later.")
		return
	}
	code, _ := single(c.Form, "code")
	name, _ := single(c.Form, "name")
	pw, ok1 := single(c.Form, "password")
	confirm, ok2 := single(c.Form, "confirm")

	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	n, err := s.st.UserCount(ctx)
	if err != nil {
		s.throttle.Refund(c.Addr)
		s.message(w, r, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	if n > 0 || s.setupCode == "" {
		s.throttle.Refund(c.Addr)
		s.ready.Store(n > 0 || s.ready.Load())
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	expired := !s.now().Before(s.setupMade.Add(SetupCodeLifetime))
	if right := auth.Equal(strings.TrimSpace(code), s.setupCode); !right || expired {
		detail := "bad_code"
		if right {
			detail = "expired_code"
		}
		s.audit(r, "anonymous", c.Addr, "setup.fail", "setup", detail)
		s.log.Warn("wrong setup code", "addr", c.Addr.String())
		s.setupForm(w, r, http.StatusUnauthorized, "That setup code is not right. Use the newest one: run aegis setup-code, or read the setup-code file in the data directory.")
		return
	}
	// The code was right: what follows is not a guess.
	s.throttle.Refund(c.Addr)
	if !validUserName(name) {
		s.setupForm(w, r, http.StatusBadRequest, "Choose a user name of 1 to 64 lower-case letters, digits, dots, dashes or underscores.")
		return
	}
	if !ok1 || !ok2 || pw != confirm {
		s.setupForm(w, r, http.StatusBadRequest, "The two passwords do not match.")
		return
	}
	hash, err := auth.HashPassword(pw, name)
	if err != nil {
		s.setupForm(w, r, http.StatusBadRequest, strengthMessage(err))
		return
	}
	// A fresh deadline: the hash above is slow by design.
	cctx, ccancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer ccancel()
	// CreateFirstAdmin re-checks "no user yet" in the same transaction as the
	// insert, so even another process sharing the store cannot add a second
	// first admin.
	u, err := s.st.CreateFirstAdmin(cctx, store.User{Name: name, Role: store.RoleAdmin, PassHash: hash})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		s.message(w, r, http.StatusServiceUnavailable, "Unavailable", "Security Goblin could not save the user. Check the database.")
		return
	}
	s.ready.Store(true)
	s.closeSetupLocked()
	s.audit(r, u.Name, c.Addr, "setup.complete", u.Name, "")
	tok, _, err := s.sessions.Create(u.Name, string(u.Role))
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.setSessionCookie(w, r, tok)
	s.log.Info("first admin created; setup is closed", "addr", c.Addr.String())
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func validUserName(name string) bool {
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func strengthMessage(err error) string {
	switch {
	case errors.Is(err, auth.ErrWeakLength):
		return "Choose a password of 12 to 1024 characters. A few random words work well."
	case errors.Is(err, auth.ErrWeakName):
		return "The password must not contain the user name."
	case errors.Is(err, auth.ErrWeakCommon):
		return "That password is on a list of commonly used passwords. Choose another."
	case errors.Is(err, auth.ErrWeakRepeat):
		return "The password repeats too few different characters."
	case errors.Is(err, auth.ErrWeakText):
		return "The password holds characters that cannot be typed."
	}
	return "Choose a stronger password."
}
