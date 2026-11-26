package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Backups from the settings page run in the background: the request starts
// one and returns at once, so a large database never runs into the HTTP
// write timeout. Only one runs at a time; a second request while one runs
// is refused. Starting one needs the admin's current password, because each
// backup prunes older ones. After a successful, checked backup the oldest
// backups this code created are removed so at most Config.BackupKeep remain.
//
// A backup is a pair: the database copy (NAME) and, when the data directory
// holds sealed settings, a copy of vault.json beside it (NAME.vault.json).
// The master key is never copied. The serve command writes both under a
// ".partial" name and renames them only after they passed their checks, so a
// file with a backup name is always a checked copy; pruning never looks at
// ".partial" files, and the serve command removes stale ones before each
// backup.
//
// Pruning orders backups by the sequence number in their names
// (security-goblin-SEQ-TIME.db, SEQ one more than the highest present),
// never by the time in the name or a file time, so a host clock jump
// cannot make a stale backup look new. Names from earlier builds
// (security-goblin-TIME.db) count as older than every numbered one.
//
// Not guaranteed: the list of kept backups is by file name in the directory
// of the backup just written; files there with other names are never
// touched, and neither are symbolic links or directories.

// DefaultBackupKeep is how many backups the settings page keeps when
// Config.BackupKeep is 0. Admins change it with the serve command's
// setting.
const DefaultBackupKeep = 5

// MaxBackupKeep bounds Config.BackupKeep.
const MaxBackupKeep = 1000

// backupTimeout bounds one background backup.
const backupTimeout = 10 * time.Minute

// Backup file names. A backup's sealed settings copy is its name plus
// BackupVaultSuffix; a file being written carries BackupPartialSuffix
// until its checks pass.
const (
	BackupVaultSuffix   = ".vault.json"
	BackupPartialSuffix = ".partial"
	maxBackupSeq        = 99999999
)

var (
	// backupSeqName is the serve command's backup name:
	// security-goblin-SEQ-YYYYMMDDTHHMMSSZ.db with an 8-digit sequence.
	backupSeqName = regexp.MustCompile(`^security-goblin-([0-9]{8})-[0-9]{8}T[0-9]{6}Z\.db$`)
	// backupLegacyName is the name earlier builds used
	// (security-goblin-YYYYMMDDTHHMMSSZ.db); such backups are pruned
	// first.
	backupLegacyName = regexp.MustCompile(`^security-goblin-[0-9]{8}T[0-9]{6}Z\.db$`)
)

// backupSeq reports a backup name's sequence (0 for a name from an earlier
// build) and whether the name is a backup name at all.
func backupSeq(name string) (uint64, bool) {
	if m := backupSeqName.FindStringSubmatch(name); m != nil {
		n, err := strconv.ParseUint(m[1], 10, 64)
		return n, err == nil
	}
	return 0, backupLegacyName.MatchString(name)
}

// BackupResult is what the serve command's backup hook reports.
type BackupResult struct {
	Path      string // the database copy (absolute, a backup name)
	VaultPath string // the sealed settings copy beside it; "" when the data directory had none
	// Checked is true only when the database copy passed store.RestoreCheck
	// and the settings copy its own check before both got their final
	// names. Nothing is pruned after a backup that is not Checked.
	Checked bool
}

// NextBackupName returns the name for the next backup in dir: the highest
// sequence among backup names there (finished, partial or settings copies)
// plus one, and the UTC time now.
func NextBackupName(dir string, now time.Time) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var top uint64
	for _, e := range entries {
		n := e.Name()
		n = strings.TrimSuffix(n, BackupPartialSuffix)
		n = strings.TrimSuffix(n, BackupVaultSuffix)
		if seq, ok := backupSeq(n); ok && seq > top {
			top = seq
		}
	}
	if top >= maxBackupSeq {
		return "", errors.New("backup sequence exhausted; move old backups away")
	}
	return fmt.Sprintf("security-goblin-%08d-%s.db", top+1, now.UTC().Format("20060102T150405Z")), nil
}

// StaleBackupAge is how long a partial file or a lone settings copy must
// have been untouched before CleanStaleBackups removes it. An "aegis
// backup" run into the same directory keeps its files fresh while it
// writes them (and links its settings copy only moments before its
// database copy), so the cleanup never takes a file another backup is
// still writing. It is a safety margin, not a setting.
const StaleBackupAge = time.Hour

// CleanStaleBackups removes, in dir, what an interrupted backup left: regular
// files named like a backup or its settings copy plus BackupPartialSuffix,
// and settings copies whose database copy is missing, once each has not
// been modified for StaleBackupAge (a file time in the future is never
// stale). It is called before a UI backup starts; the web layer runs one
// at a time, and the age keeps it off the files of a concurrent "aegis
// backup" in the same directory. It returns how many it removed.
func CleanStaleBackups(dir string) (int, error) {
	return cleanStaleBackups(dir, time.Now())
}

func cleanStaleBackups(dir string, now time.Time) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	present := map[string]bool{}
	for _, e := range entries {
		present[e.Name()] = true
	}
	removed := 0
	var firstErr error
	for _, e := range entries {
		n := e.Name()
		stale := false
		if base, ok := strings.CutSuffix(n, BackupPartialSuffix); ok {
			_, isDB := backupSeq(base)
			_, isVault := backupSeq(strings.TrimSuffix(base, BackupVaultSuffix))
			stale = isDB || (strings.HasSuffix(base, BackupVaultSuffix) && isVault)
		} else if db, ok := strings.CutSuffix(n, BackupVaultSuffix); ok {
			if _, isDB := backupSeq(db); isDB && !present[db] {
				stale = true
			}
		}
		if !stale {
			continue
		}
		p := filepath.Join(dir, n)
		if fi, err := os.Lstat(p); err != nil || now.Sub(fi.ModTime()) < StaleBackupAge {
			continue // gone, or possibly still being written by another backup
		}
		gone, err := removeRegular(p)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if gone {
			removed++
		}
	}
	return removed, firstErr
}

// removeRegular removes path only when it is a regular file (never a link
// or directory) and reports whether it did. A missing file is not an error.
func removeRegular(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !fi.Mode().IsRegular() {
		return false, err
	}
	if err := os.Remove(path); err != nil {
		return false, err
	}
	return true, nil
}

// Backup failure classes (fixed vocabulary) for the log and the card.
const (
	backupFailFull     = "full"
	backupFailCorrupt  = "corrupt"
	backupFailNewer    = "newer_format"
	backupFailUnsafe   = "unsafe_path"
	backupFailTimeout  = "timeout"
	backupFailCanceled = "canceled"
	backupFailOther    = "other"
)

var backupFailText = map[string]string{
	backupFailFull:     "the disk is full",
	backupFailCorrupt:  "the copy failed its checks",
	backupFailNewer:    "the database was written by a newer Security Goblin",
	backupFailUnsafe:   "a backup path is not safe (owner, mode, link or an existing file)",
	backupFailTimeout:  "it took longer than the time limit",
	backupFailCanceled: "it was cancelled (shutdown)",
	backupFailOther:    "an unexpected error",
}

// BackupFailClass names why a backup failed, from the fixed vocabulary the
// status uses (for the aegis backup command's record).
func BackupFailClass(err error) string { return backupFailClass(err) }

// backupFailClass names why a backup failed, from a fixed vocabulary.
func backupFailClass(err error) string {
	switch {
	case errors.Is(err, store.ErrFull), errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return backupFailFull
	case errors.Is(err, store.ErrNewerFormat):
		return backupFailNewer
	case errors.Is(err, store.ErrCorrupt):
		return backupFailCorrupt
	case errors.Is(err, store.ErrUnsafePath), errors.Is(err, store.ErrConflict), errors.Is(err, os.ErrExist):
		return backupFailUnsafe
	case errors.Is(err, context.DeadlineExceeded):
		return backupFailTimeout
	case errors.Is(err, context.Canceled):
		return backupFailCanceled
	}
	return backupFailOther
}

type backupState struct {
	running   bool
	started   time.Time
	haveLast  bool
	lastAt    time.Time
	lastOK    bool
	lastPath  string
	lastVault bool
	lastClass string
	pruned    int
	pruneFail bool   // removing older backups failed after the last good backup
	pruneCls  string // its class (backupFail*)
	closed    bool
}

// backupCard is the settings page's view of the background backup.
type backupCard struct {
	Running   bool
	Started   string
	HaveLast  bool
	LastAt    string
	LastOK    bool
	LastPath  string
	LastVault bool   // the last backup holds a sealed settings copy
	LastWhy   string // fixed text for the failure class
	Pruned    int
	Keep      int
	PruneWhy  string // fixed text when removing older backups failed, "" otherwise
	// The last "aegis backup" command (Hooks.BackupRecord).
	CLIKnown bool
	CLIAt    string
	CLIOK    bool
	CLIWhy   string
}

// cliBackup returns the last "aegis backup" command's record, if any.
func (s *Server) cliBackup() (store.BackupRecord, bool) {
	if s.hooks.BackupRecord == nil {
		return store.BackupRecord{}, false
	}
	r, ok := s.hooks.BackupRecord()
	if !ok || r.At.IsZero() {
		return store.BackupRecord{}, false
	}
	return r, true
}

func (s *Server) backupKeep() int {
	if s.cfg.BackupKeep > 0 {
		return s.cfg.BackupKeep
	}
	return DefaultBackupKeep
}

func (s *Server) backupCard() backupCard {
	s.bkMu.Lock()
	b := s.bk
	s.bkMu.Unlock()
	c := backupCard{Running: b.running, HaveLast: b.haveLast, LastOK: b.lastOK, LastPath: vis(b.lastPath),
		LastVault: b.lastVault, Pruned: b.pruned, Keep: s.backupKeep()}
	if b.running {
		c.Started = fmtTime(b.started)
	}
	if b.haveLast {
		c.LastAt = fmtTime(b.lastAt)
	}
	if b.haveLast && b.lastOK && b.pruneFail {
		c.PruneWhy = backupFailText[b.pruneCls]
		if c.PruneWhy == "" {
			c.PruneWhy = backupFailText[backupFailOther]
		}
	}
	if b.haveLast && !b.lastOK {
		c.LastWhy = backupFailText[b.lastClass]
		if c.LastWhy == "" {
			c.LastWhy = backupFailText[backupFailOther]
		}
	}
	if r, ok := s.cliBackup(); ok {
		c.CLIKnown, c.CLIAt, c.CLIOK = true, fmtTime(r.At), r.OK
		if !r.OK {
			c.CLIWhy = backupFailText[r.Class]
			if c.CLIWhy == "" {
				c.CLIWhy = backupFailText[backupFailOther]
			}
		}
	}
	return c
}

func (s *Server) settingsBackupPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	fail := func(status int, m string) { s.settingsView(w, r, c, status, m, "") }
	if s.hooks.BackupNow == nil {
		fail(http.StatusNotImplemented, "Backups from the web page are not available in this build. Use the aegis backup command.")
		return
	}
	// Each backup prunes older ones, so a stolen session must not be able
	// to replace every good backup: the current password is needed.
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	release, held := s.holdActor(w, r, c, fail)
	if !held {
		return
	}
	defer release()
	s.bkMu.Lock()
	switch {
	case s.bk.closed:
		s.bkMu.Unlock()
		fail(http.StatusServiceUnavailable, "Security Goblin is shutting down; no new backup was started.")
		return
	case s.bk.running:
		s.bkMu.Unlock()
		fail(http.StatusConflict, "A backup is already running. Wait for it to finish, then start another.")
		return
	}
	s.bk.running, s.bk.started = true, s.now()
	s.bkWG.Add(1)
	s.bkMu.Unlock()
	release()
	s.audit(r, c.Session.User, c.Addr, "backup.start", "database", "")
	go s.runBackup(c.Session.User, c.Addr)
	http.Redirect(w, r, "/settings?done=backup", http.StatusSeeOther)
}

// runBackup runs one background backup and records its result. A panic in
// the hook is recovered and recorded as a failure.
func (s *Server) runBackup(actor string, addr netip.Addr) {
	defer s.bkWG.Done()
	res, pruned, perr, err := s.backupOnce()
	class, pclass := "", ""
	if err != nil {
		class = backupFailClass(err)
	} else if perr != nil {
		pclass = backupFailClass(perr)
	}
	s.bkMu.Lock()
	s.bk.running = false
	s.bk.haveLast, s.bk.lastAt, s.bk.lastOK, s.bk.pruned = true, s.now(), err == nil, pruned
	s.bk.pruneFail, s.bk.pruneCls = perr != nil && err == nil, pclass
	s.bk.lastPath, s.bk.lastVault, s.bk.lastClass = "", false, class
	if err == nil {
		s.bk.lastPath, s.bk.lastVault = res.Path, res.VaultPath != ""
	}
	s.bkMu.Unlock()
	if err != nil {
		s.log.Error("backup failed", "class", class)
		s.auditBg(actor, addr, "backup.create", "database", "fail,class="+class)
		return
	}
	detail := "ok,pruned=" + strconv.Itoa(pruned)
	if perr != nil {
		detail += ",prune=fail,class=" + pclass
	}
	if res.VaultPath != "" {
		detail += ",vault=copied"
	} else {
		detail += ",vault=none"
	}
	s.auditBg(actor, addr, "backup.create", "database", detail)
}

// backupOnce runs the hook and then prunes. perr is a pruning failure
// after a good backup (the backup stands; the card, audit and status say
// that older ones could not all be removed).
func (s *Server) backupOnce() (res BackupResult, pruned int, perr, err error) {
	defer func() {
		if p := recover(); p != nil {
			res, pruned, perr, err = BackupResult{}, 0, nil, errors.New("backup hook panicked")
		}
	}()
	ctx, cancel := context.WithTimeout(s.bgCtx, backupTimeout)
	defer cancel()
	res, err = s.hooks.BackupNow(ctx)
	if err != nil {
		return BackupResult{}, 0, nil, err
	}
	pruned, perr = pruneBackups(res, s.backupKeep())
	if perr != nil {
		s.log.Warn("removing old backups failed; the new backup is fine", "class", backupFailClass(perr), "removed", pruned)
	}
	return res, pruned, perr, nil
}

// backupStatusJSON is the background backup's state for GET /api/v1/status:
// fixed words and counts only (never a path or error text).
//
// The last backup is the newer of the server's own (since start) and the
// last "aegis backup" command's (kept in the data directory); Source says
// which: "server" or "cli".
type backupStatusJSON struct {
	Known       bool       `json:"known"` // a server backup ran since start, or the aegis backup command left a record
	Source      string     `json:"source"`
	Running     bool       `json:"running"`
	LastAt      *time.Time `json:"last_at"`
	LastOK      bool       `json:"last_ok"`
	LastClass   string     `json:"last_class"` // failure class, "" when ok
	Pruned      int        `json:"pruned"`
	PruneFailed bool       `json:"prune_failed"` // removing older backups failed after the last good backup
	PruneClass  string     `json:"prune_class"`
}

func (s *Server) backupStatus() backupStatusJSON {
	s.bkMu.Lock()
	b := s.bk
	s.bkMu.Unlock()
	out := backupStatusJSON{Known: b.haveLast, Running: b.running}
	if b.haveLast {
		t := b.lastAt.UTC()
		out.Source = "server"
		out.LastAt, out.LastOK, out.LastClass, out.Pruned = &t, b.lastOK, vocab(b.lastClass), b.pruned
		out.PruneFailed, out.PruneClass = b.pruneFail, vocab(b.pruneCls)
	}
	if r, ok := s.cliBackup(); ok && (!b.haveLast || r.At.After(b.lastAt)) {
		t := r.At.UTC()
		class := ""
		if !r.OK {
			class = vocab(r.Class)
		}
		out.Known, out.Source = true, store.BackupSourceCLI
		out.LastAt, out.LastOK, out.LastClass, out.Pruned = &t, r.OK, class, 0
		out.PruneFailed, out.PruneClass = false, ""
	}
	return out
}

// pruneBackups keeps the newest keep backups in the directory of the one
// just written, ordered by the sequence in their names (backupSeq). It
// removes only regular files with a backup name (and each one's settings
// copy), never the backup just written, and does nothing unless that
// backup is Checked, its path is absolute, its name is a backup name and it
// is still a regular file there: the newest kept backup is then a checked
// one, so pruning never removes the only backup that passed its checks.
// ".partial" files never have a backup name and are never counted or
// removed here.
func pruneBackups(res BackupResult, keep int) (int, error) {
	written := res.Path
	if keep < 1 || !res.Checked || !filepath.IsAbs(written) {
		return 0, nil
	}
	dir, base := filepath.Split(written)
	if _, ok := backupSeq(base); !ok {
		return 0, nil
	}
	if fi, err := os.Lstat(written); err != nil || !fi.Mode().IsRegular() {
		return 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	type backup struct {
		name string
		seq  uint64
	}
	var list []backup
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if seq, ok := backupSeq(e.Name()); ok {
			list = append(list, backup{e.Name(), seq})
		}
	}
	slices.SortFunc(list, func(a, b backup) int {
		if c := cmp.Compare(a.seq, b.seq); c != 0 {
			return c
		}
		return strings.Compare(a.name, b.name)
	})
	if len(list) <= keep {
		return 0, nil
	}
	removed := 0
	var firstErr error
	for _, b := range list[:len(list)-keep] {
		if b.name == base {
			continue
		}
		p := filepath.Join(dir, b.name)
		// Re-check right before removing: never follow a link swapped in.
		if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if err := os.Remove(p); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		removed++
		if _, err := removeRegular(p + BackupVaultSuffix); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return removed, firstErr
}

// Close stops background work: it refuses new backups, cancels a running
// one and waits for it to end, then writes the anonymous-audit summary row
// for rows suppressed and not yet reported (the caller closes the store
// after Close returns). Safe to call more than once.
func (s *Server) Close() {
	s.bkMu.Lock()
	s.bk.closed = true
	s.bkMu.Unlock()
	s.bgCancel()
	s.bkWG.Wait()
	s.removeHealthToken()
	s.drainAnonAudit()
}

// auditBg writes an audit entry outside a request (background work).
func (s *Server) auditBg(actor string, addr netip.Addr, action, target, detail string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a := ""
	if addr.IsValid() {
		a = addr.String()
	}
	if err := s.st.Audit(ctx, store.AuditEntry{At: s.now(), Actor: actor, Addr: a, Action: action, Target: target, Detail: detail}); err != nil {
		s.log.Error("writing an audit entry failed", "action", action)
	}
}
