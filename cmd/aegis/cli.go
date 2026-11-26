package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/auth"
	"github.com/UnixDaemon12/security-goblin/internal/store"
	"github.com/UnixDaemon12/security-goblin/internal/vault"
	"github.com/UnixDaemon12/security-goblin/internal/web"
)

// version is set at build time: go build -ldflags "-X main.version=1.0.0".
var version = "dev"

const usageText = `Security Goblin (aegis): homelab security event monitor.

Usage:
  aegis serve                 run the server (configured by AEGIS_* environment variables)
  aegis setup-code            print the first-run setup code of a server waiting for setup
                              (the code is never written to the log)
  aegis healthcheck           exit 0 when the local server answers /healthz (alive), else 1
  aegis healthcheck --detection
                              exit 0 only when the detection engine reports ok, else 1
  aegis passwd <user>         set a user's password (reads it twice from standard input)
  aegis backup <dest>         write a checked backup pair: the database to <dest> and the
                              sealed settings to <dest>.vault.json (never the master key)
  aegis restore-check <file>  check a backup file and describe it
  aegis restore <backup> <empty-datadir>
                              copy a checked backup pair into a new or empty private
                              data directory, with a new lineage (never overwrites)
  aegis pair list | revoke <pair-id> | resume <pair-id> | disconnect-all --yes
                              suite pairings, offline (the server must be stopped)
  aegis size-policy [prune|refuse <high%> <low%>]
                              show or set size-based retention, offline (default prune 90 80)
  aegis size-policy floor-share [<pct>]
                              show or set the recent floor's share of the size cap,
                              offline (5 to 50, default 33)
  aegis evidence-policy [show | default | set NAME=VALUE...]
                              show or set protected evidence per incident, offline
                              (keep-first=256 keep-last=256 cooldown=10m max-rows=500)
  aegis version               print the version
  aegis help                  print this help

  aegis [--summary-only]      legacy offline mode: read NDJSON events on standard
                              input and write findings (unchanged)

Configuration: docs/configuration.md. passwd and backup use AEGIS_DATA_DIR
(or the default data directory). passwd, pair, size-policy and evidence-policy need the
server stopped;
backup works while it runs.
`

// subcommands maps names to handlers. Anything else falls through to the
// legacy offline mode, whose arguments and output are unchanged.
var subcommands = map[string]func(ctx context.Context, args []string, io cliIO) error{
	"serve":         cmdServe,
	"setup-code":    cmdSetupCode,
	"healthcheck":   cmdHealthcheck,
	"passwd":        cmdPasswd,
	"backup":        cmdBackup,
	"restore-check": cmdRestoreCheck,
	"version":       cmdVersion,
	"help":          cmdHelp,
}

type cliIO struct {
	in      io.Reader
	out     io.Writer
	errOut  io.Writer
	environ []string
	isTTY   bool // standard input is a terminal
}

// errSubUsage is a usage error of a subcommand (exit status 2).
var errSubUsage = errors.New("usage")

func runSub(ctx context.Context, name string, args []string, cio cliIO) error {
	f, ok := subcommands[name]
	if !ok {
		return errSubUsage
	}
	return f(ctx, args, cio)
}

func cmdHelp(_ context.Context, args []string, cio cliIO) error {
	if len(args) != 0 {
		return errSubUsage
	}
	_, err := io.WriteString(cio.out, usageText)
	return err
}

func cmdVersion(_ context.Context, args []string, cio cliIO) error {
	if len(args) != 0 {
		return errSubUsage
	}
	_, err := fmt.Fprintf(cio.out, "security-goblin %s\n", version)
	return err
}

func cmdServe(ctx context.Context, args []string, cio cliIO) error {
	if len(args) != 0 {
		return errSubUsage
	}
	return runServe(ctx, cio.environ, cio.errOut)
}

// cmdSetupCode prints <data>/setup-code. The running server writes it while
// no user exists, rewrites it when the code is renewed and removes it when
// setup completes; the code itself is never logged. The command refuses a
// file older than the code's lifetime: such a file is left over from a
// server that stopped during first run or could not remove it, and its code
// no longer works. It never opens the database, so it is safe to run as root
// or while the server runs.
func cmdSetupCode(_ context.Context, args []string, cio cliIO) error {
	if len(args) != 0 {
		return errSubUsage
	}
	dir, err := envFrom(cio.environ).dataDir()
	if err != nil {
		return err
	}
	b, mod, err := readSetupCode(web.SetupCodePath(dir))
	if err != nil {
		return errors.New("no setup code: setup is already complete, or the server is not running yet (start it with aegis serve)")
	}
	if age := time.Since(mod); age > web.SetupCodeLifetime+setupCodeSlack || age < -setupCodeSlack {
		return errors.New("no current setup code: the setup-code file is left over (setup completed, or the server stopped during first run); start aegis serve and run this again")
	}
	_, err = fmt.Fprintln(cio.out, b)
	return err
}

// setupCodeSlack covers the server's 30-second renewal sweep and small
// clock steps.
const setupCodeSlack = 2 * time.Minute

// readSetupCode reads the small setup-code file without following a
// symlink and checks it is one line of URL-safe token characters. It
// returns the file's modification time too.
func readSetupCode(path string) (string, time.Time, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", time.Time{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 256 || fi.Mode().Perm()&0o077 != 0 {
		return "", time.Time{}, errors.New("setup-code is not a private small regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil || len(b) > 256 {
		return "", time.Time{}, errors.New("setup-code unreadable")
	}
	code := strings.TrimSuffix(string(b), "\n")
	if code == "" {
		return "", time.Time{}, errors.New("setup-code empty")
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", time.Time{}, errors.New("setup-code malformed")
		}
	}
	return code, fi.ModTime(), nil
}

// maxPasswordLine bounds one password line read from standard input.
const maxPasswordLine = 1024 + 2

// readPasswordLine reads one line (without its CR/LF) of at most
// maxPasswordLine bytes.
func readPasswordLine(r *bufio.Reader) (string, error) {
	var b []byte
	for {
		c, err := r.ReadByte()
		if err == io.EOF && len(b) > 0 {
			break
		}
		if err != nil {
			return "", errors.New("expected the new password twice, one per line, on standard input")
		}
		if c == '\n' {
			break
		}
		if len(b) >= maxPasswordLine {
			return "", errors.New("the password line is too long")
		}
		b = append(b, c)
	}
	return strings.TrimRight(string(b), "\r"), nil
}

// cmdPasswd sets a user's password from two lines of standard input. The
// server must be stopped (the database is locked while it runs); sessions
// end with the restart anyway. Echo is not turned off on a terminal (no
// extra dependency): pipe the password in, e.g. from a private file.
func cmdPasswd(ctx context.Context, args []string, cio cliIO) error {
	if len(args) != 1 {
		return errSubUsage
	}
	name := args[0]
	dir, err := envFrom(cio.environ).dataDir()
	if err != nil {
		return err
	}
	if cio.isTTY {
		fmt.Fprintln(cio.errOut, "Warning: what you type is shown on screen. To avoid that, run: aegis passwd "+name+" < file-holding-the-password-twice")
		fmt.Fprintln(cio.errOut, "New password, then the same again:")
	}
	r := bufio.NewReaderSize(cio.in, 4096)
	pw, err := readPasswordLine(r)
	if err != nil {
		return err
	}
	again, err := readPasswordLine(r)
	if err != nil {
		return err
	}
	if pw != again {
		return errors.New("the two passwords do not match")
	}
	hash, err := auth.HashPassword(pw, name)
	if err != nil {
		return fmt.Errorf("password refused: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	st, err := store.Open(ctx, dir)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return errors.New("the database is in use: stop aegis serve first")
		}
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()
	u, err := st.GetUser(ctx, name)
	if err != nil {
		return errors.New("no such user")
	}
	u.PassHash, u.PasswordSet = hash, time.Now().UTC()
	if err := st.UpdateUser(ctx, u); err != nil {
		return fmt.Errorf("saving the password failed: %w", err)
	}
	if err := st.Audit(ctx, store.AuditEntry{Actor: "system", Action: "user.password", Target: name, Detail: "cli"}); err != nil {
		fmt.Fprintln(cio.errOut, "warning: the change was saved but could not be audited")
	}
	_, err = fmt.Fprintf(cio.out, "password changed for %s\n", name)
	return err
}

// cmdBackup writes a checked backup pair (database and sealed settings,
// see writeBackupPair); it works while the server runs. The master key is
// used, when this environment has it, only to check the settings copy; a
// key that is set but unusable fails the backup. The outcome is recorded
// in the data directory (store.WriteBackupRecord) for the server's status.
func cmdBackup(ctx context.Context, args []string, cio cliIO) error {
	if len(args) != 1 || args[0] == "" || strings.IndexByte(args[0], 0) >= 0 {
		return errSubUsage
	}
	e := envFrom(cio.environ)
	dir, err := e.dataDir()
	if err != nil {
		return err
	}
	dest, err := filepath.Abs(args[0])
	if err != nil {
		return errSubUsage
	}
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	res, err := cliBackup(ctx, dir, dest, e, cio)
	if rerr := recordCLIBackup(dir, err); rerr != nil && err == nil {
		fmt.Fprintln(cio.errOut, "warning: the backup is fine, but its result could not be recorded for the status page")
	}
	if err != nil {
		return fmt.Errorf("backup failed: %w", err)
	}
	if err := printInfo(cio.out, dest, res.Info); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(cio.out, vaultLine(res.Vault, res.VaultCheck)); err != nil {
		return err
	}
	if res.VaultCheck == vaultCopied {
		fmt.Fprintln(cio.errOut, "warning: the sealed settings copy was not unsealed because the master key is not set here; it was compared byte for byte with the original")
	}
	_, err = fmt.Fprintln(cio.out, "keep the master key backed up separately: it is not in the backup")
	return err
}

func cliBackup(ctx context.Context, dir, dest string, e env, cio cliIO) (pairResult, error) {
	key, err := optionalKey(e, dir)
	if err != nil {
		return pairResult{}, err
	}
	created, err := prepareBackupDir(dir, filepath.Dir(dest))
	if err != nil {
		return pairResult{}, err
	}
	if created {
		fmt.Fprintf(cio.errOut, "created the backup directory %s (mode 0700)\n", filepath.Dir(dest))
	}
	return writeBackupPair(ctx, dir, dest, key, func(ctx context.Context, d string) (store.BackupInfo, error) {
		return store.BackupDir(ctx, dir, d)
	})
}

// recordCLIBackup records the command's outcome in the data directory
// when it holds a database (so a wrong AEGIS_DATA_DIR leaves nothing
// behind). Only the time, ok and a fixed failure class are kept.
func recordCLIBackup(dir string, berr error) error {
	if fi, err := os.Lstat(filepath.Join(dir, store.DBFileName)); err != nil || !fi.Mode().IsRegular() {
		return errors.New("no database in the data directory")
	}
	r := store.BackupRecord{At: time.Now(), OK: berr == nil, Source: store.BackupSourceCLI}
	if berr != nil {
		r.Class = web.BackupFailClass(berr)
	}
	return store.WriteBackupRecord(dir, r)
}

// prepareBackupDir checks the backup's directory before anything is
// written, with messages that name it. The default destination,
// <data>/backups (where the settings page writes), is created (0700) when
// it is missing; any other missing directory is an error. created reports
// whether this call made it.
func prepareBackupDir(dataDir, bdir string) (created bool, err error) {
	fi, err := os.Lstat(bdir)
	if errors.Is(err, fs.ErrNotExist) {
		if bdir != filepath.Join(dataDir, "backups") {
			return false, fmt.Errorf("%w: the backup directory %s does not exist; create it first (mkdir -m 0700 %s, as the user that runs Security Goblin)", fs.ErrNotExist, bdir, bdir)
		}
		if _, err := os.Lstat(dataDir); err != nil {
			return false, fmt.Errorf("%w: the data directory %s is not accessible (is AEGIS_DATA_DIR right, and are you the user that runs Security Goblin?)", store.ErrUnsafePath, dataDir)
		}
		if err := os.Mkdir(bdir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return false, fmt.Errorf("%w: cannot create the backup directory %s", store.ErrUnsafePath, bdir)
		} else if err == nil {
			created = true
		}
		fi, err = os.Lstat(bdir)
	}
	switch {
	case err != nil:
		return false, fmt.Errorf("%w: the backup directory %s is not accessible (run as the user that runs Security Goblin)", store.ErrUnsafePath, bdir)
	case fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir():
		return false, fmt.Errorf("%w: the backup directory %s is not a plain directory", store.ErrUnsafePath, bdir)
	case fi.Mode().Perm()&0o022 != 0:
		return false, fmt.Errorf("%w: the backup directory %s is writable by group or other users; run chmod 0700 on it", store.ErrUnsafePath, bdir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
		return false, fmt.Errorf("%w: the backup directory %s is not owned by this user; run the backup as the user that runs Security Goblin", store.ErrUnsafePath, bdir)
	}
	return created, nil
}

func cmdRestoreCheck(ctx context.Context, args []string, cio cliIO) error {
	if len(args) != 1 || args[0] == "" || strings.IndexByte(args[0], 0) >= 0 {
		return errSubUsage
	}
	if abs, err := filepath.Abs(args[0]); err != nil {
		return errSubUsage
	} else if err := refuseHotBackup(abs); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	info, err := store.Files{}.RestoreCheck(ctx, args[0])
	if err != nil {
		return fmt.Errorf("the backup failed its checks: %w", err)
	}
	raw, present, err := readVaultFile(args[0] + web.BackupVaultSuffix)
	if err != nil || (present && vault.CheckFormat(raw) != nil) {
		return errors.New("the sealed settings copy beside the backup failed its checks")
	}
	if err := printInfo(cio.out, args[0], info); err != nil {
		return err
	}
	how := vaultNone
	if present {
		how = vaultPresent
	}
	_, err = fmt.Fprintln(cio.out, vaultLine(args[0]+web.BackupVaultSuffix, how))
	return err
}

func printInfo(w io.Writer, path string, info store.BackupInfo) error {
	from := info.RestoredFrom
	if from == "" {
		from = "-"
	}
	_, err := fmt.Fprintf(w, "ok: %s\nlineage: %s\nrestored_from: %s\nschema_version: %d\nepoch: %d\ncreated: %s\nsqlite: %s\nevents: %d\nincidents: %d\n",
		path, info.Lineage, from, info.SchemaVersion, info.Epoch, info.Created.Format(time.RFC3339), info.SQLiteVersion, info.Events, info.Incidents)
	return err
}

func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
