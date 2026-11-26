package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/store"
	"github.com/UnixDaemon12/security-goblin/internal/suite"
	"github.com/UnixDaemon12/security-goblin/internal/suite/pairstore"
	"github.com/UnixDaemon12/security-goblin/internal/suite/provider"
	"github.com/UnixDaemon12/security-goblin/internal/vault"
)

// "aegis pair": suite pairing from the command line, offline. The pairing
// window and pending requests live only in the running server's memory
// and there is no admin socket, so the command works on the data
// directory while the server is stopped: it takes the database's
// directory lock (store.Open) first and refuses when the server holds it.
// It never creates a database, a master key or pairing records: on a data
// directory where pairing was never set up it says so and changes nothing.
//
//	aegis pair list                    every pair record
//	aegis pair revoke <pair-id>        tombstone one pairing (the 26-character pair ID)
//	aegis pair resume <pair-id>        confirm a dormant pairing, or one held after a restore
//	aegis pair disconnect-all --yes    end every pairing and replace the identity key
//
// When a change's outcome is unknown (the records write could not be
// confirmed and did not read back: provider.ErrRecordsFrozen), the command
// says the records may or may not have changed, audits the attempt as
// uncertain and exits non-zero; it never claims nothing changed.
//
// open, approve and deny need the running server: use Settings > Pairing.

const pairUsage = `usage: aegis pair list | revoke <pair-id> | resume <pair-id> | disconnect-all --yes
Works only while aegis serve is stopped. To open a window, allow or deny,
use Settings > Pairing in the web UI.
`

var (
	errPairLive  = errors.New("open, approve and deny need the running server: use Settings > Pairing in the web UI (over HTTPS)")
	errPairInUse = errors.New("the database is in use: stop aegis serve first (aegis pair changes the pairing records offline only)")
	errPairNever = errors.New("suite pairing was never set up on this data directory: there are no pairing records")
	errPairNoDB  = errors.New("there is no Security Goblin database in the data directory")
)

func init() { subcommands["pair"] = cmdPair }

func cmdPair(ctx context.Context, args []string, cio cliIO) (err error) {
	if len(args) == 0 {
		_, _ = io.WriteString(cio.errOut, pairUsage)
		return errSubUsage
	}
	switch {
	case args[0] == "list" && len(args) == 1:
	case (args[0] == "revoke" || args[0] == "resume") && len(args) == 2 && args[1] != "":
	case args[0] == "disconnect-all" && len(args) == 2 && args[1] == "--yes":
	case args[0] == "open" || args[0] == "approve" || args[0] == "deny":
		return errPairLive
	default:
		_, _ = io.WriteString(cio.errOut, pairUsage)
		return errSubUsage
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	ps, err := openPairing(ctx, envFrom(cio.environ))
	if errors.Is(err, errPairNever) && args[0] == "list" {
		_, err = fmt.Fprintln(cio.out, "no pairings: suite pairing was never set up on this data directory")
		return err
	}
	if err != nil {
		return err
	}
	defer func() {
		// The pairing records are committed by now; a close that could not
		// finish the last checkpoint or record the clean shutdown is
		// reported (accepted risk A1), never silently ignored.
		// mainSub prints the returned error on stderr and exits 1; when
		// the command already failed, the close failure is a warning.
		if cerr := ps.close(); cerr != nil {
			if err == nil {
				err = cerr
			} else {
				_, _ = fmt.Fprintln(cio.errOut, "warning: "+cerr.Error())
			}
		}
	}()
	switch args[0] {
	case "list":
		return printPairs(cio.out, ps.svc.List())
	case "revoke":
		if err := ps.svc.Revoke(args[1]); err != nil {
			return ps.pairErr(ctx, err, "pairing.revoke", args[1])
		}
		ps.audit(ctx, "pairing.revoke", args[1])
		_, err = fmt.Fprintf(cio.out, "revoked %s; the other tool loses access at its next call\n", args[1])
		return err
	case "resume":
		if err := ps.svc.Provider().Resume(args[1]); err != nil {
			return ps.pairErr(ctx, err, "pairing.resume", args[1])
		}
		ps.audit(ctx, "pairing.resume", args[1])
		_, err = fmt.Fprintf(cio.out, "resumed %s; the other tool has access again from its next call\n", args[1])
		return err
	default: // disconnect-all
		if err := ps.svc.DisconnectAll(); err != nil {
			return ps.pairErr(ctx, err, "pairing.disconnect_all", "all")
		}
		ps.audit(ctx, "pairing.disconnect_all", "all")
		_, err = fmt.Fprintln(cio.out, "every pairing ended and this tool has a new identity key; every tool must pair again")
		return err
	}
}

// Fixed texts of a failed pair command.
var (
	errPairNotChanged = errors.New("the pairing records could not be changed; nothing was changed")
	errPairUncertain  = errors.New("the pairing records may or may not have changed: the write could not be confirmed and the records did not read back. Run aegis pair list to see the state, then repeat the command if it is still needed")
)

// pairErr keeps the provider's fixed texts and hides anything else. An
// unknown outcome (ErrRecordsFrozen, or an unsettled store error) is
// reported as such and audited with result uncertain (RC-SUITE-3).
func (ps *pairSession) pairErr(ctx context.Context, err error, action, target string) error {
	switch {
	case errors.Is(err, provider.ErrNoPair):
		return provider.ErrNoPair
	case pairUncertain(err):
		ps.auditDetail(ctx, action, target, "cli uncertain")
		return errPairUncertain
	}
	return errPairNotChanged
}

// pairUncertain reports an error whose outcome is unknown.
func pairUncertain(err error) bool {
	if errors.Is(err, provider.ErrRecordsFrozen) || errors.Is(err, pairstore.ErrUnsettled) {
		return true
	}
	var u interface{ Unsettled() bool }
	return errors.As(err, &u) && u.Unsettled()
}

type pairSession struct {
	st  *store.SQLite
	svc *suite.Service
}

// openPairing opens the store (taking the directory lock: refused while
// the server runs), then the vault with the existing master key, then the
// provider. It creates nothing.
func openPairing(ctx context.Context, e env) (_ *pairSession, err error) {
	dir, err := e.dataDir()
	if err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(filepath.Join(dir, store.DBFileName)); err != nil || !fi.Mode().IsRegular() {
		return nil, errPairNoDB
	}
	keyPath, _, err := vault.KeyPath(e.get, dir)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	st, err := store.Open(ctx, dir)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, errPairInUse
		}
		return nil, fmt.Errorf("database: %w", err)
	}
	defer func() {
		if err != nil {
			st.Close()
		}
	}()
	key, _, err := vault.LoadKey(keyPath, false)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	v, err := vault.Open(vault.Path(dir), key)
	if err != nil {
		return nil, fmt.Errorf("sealed settings: %w", err)
	}
	if !v.Has(pairstore.SecretName) {
		return nil, errPairNever
	}
	ps := &pairSession{st: st}
	svc, err := suite.New(suite.Config{Secrets: v, Settings: st, Version: version, Lockdown: true,
		Audit: cliSuiteAuditor{st}, Started: time.Now()})
	if err != nil {
		return nil, fmt.Errorf("pairing records: %w", err)
	}
	ps.svc = svc
	return ps, nil
}

// errPairClose is reported when the database did not close cleanly after
// a pair command: any change it made is committed, but the last checkpoint
// or the clean-shutdown marker failed, so the next start checks the
// database (and replays its write-ahead log) before use.
var errPairClose = errors.New("the database did not close cleanly (final checkpoint or clean-shutdown marker); any change above is saved, and the next start checks the database before use")

// pairCloseStore closes the store; tests replace it.
var pairCloseStore = (*store.SQLite).CloseTimed

// close waits for the provider's audit records, then releases the store.
// It returns errPairClose when the close failed, the last checkpoint was
// incomplete or the clean-shutdown marker could not be written.
func (ps *pairSession) close() error {
	ps.svc.FlushAudit()
	ct, err := pairCloseStore(ps.st)
	if err != nil || ct.MarkerFailed || ct.CheckpointIncomplete {
		return errPairClose
	}
	return nil
}

func (ps *pairSession) audit(ctx context.Context, action, target string) {
	ps.auditDetail(ctx, action, target, "cli")
}

func (ps *pairSession) auditDetail(ctx context.Context, action, target, detail string) {
	if err := ps.st.Audit(ctx, store.AuditEntry{Actor: "system", Action: action, Target: cliTarget(target), Detail: detail}); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the change was saved but could not be audited")
	}
}

// cliTarget keeps a typed pair ID fit for the audit log.
func cliTarget(s string) string {
	if s == "all" {
		return s
	}
	if len(s) > 64 {
		return "(not an id)"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return "(not an id)"
		}
	}
	return s
}

// cliSuiteAuditor writes the provider's audit records, as the server does.
type cliSuiteAuditor struct{ st store.Store }

func (a cliSuiteAuditor) Audit(e provider.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	writeSuiteAudit(ctx, a.st, e, func(error) {
		fmt.Fprintln(os.Stderr, "warning: a pairing audit record could not be written")
	})
}

// printPairs writes one line per pair record. Names and software are the
// other tool's own words: control and bidirectional characters become '?'.
func printPairs(w io.Writer, pairs []provider.PairView) error {
	if len(pairs) == 0 {
		_, err := fmt.Fprintln(w, "no pairings")
		return err
	}
	for _, p := range pairs {
		grants := strings.Join(p.Grants, ",")
		if grants == "" {
			grants = "-"
		}
		if _, err := fmt.Fprintf(w, "%s  %-8s  %s  %s %s  fingerprint %s  shares %s  last seen %s  generation c%d/p%d\n",
			p.PairID, p.State, cliText(p.Name), cliText(p.Software), cliText(p.Version), p.Fingerprint, cliText(grants),
			fmtCLITime(p.LastSeen), p.EpochC, p.EpochP); err != nil {
			return err
		}
	}
	return nil
}

func cliText(s string) string {
	s = event.SanitizeText(s)
	if s == "" {
		return "-"
	}
	return s
}

func fmtCLITime(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}
