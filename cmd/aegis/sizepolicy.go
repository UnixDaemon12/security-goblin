package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/store"
	"github.com/UnixDaemon12/security-goblin/internal/web"
)

// "aegis size-policy": show or change what size-based retention does near
// the database size cap (Settings > Retention > Maximum database size).
// The policy is a store-owned setting with no web form yet, so this is the
// admin's way to change the documented default (prune, 90%, 80%). Like
// passwd it works offline: it takes the database lock and refuses while
// aegis serve runs. It never creates a database.
//
//	aegis size-policy                         print the policy in force
//	aegis size-policy prune <high%> <low%>    delete oldest unprotected events from high% down to low%
//	aegis size-policy refuse <high%> <low%>   delete nothing; refuse new events at the cap
//	aegis size-policy floor-share             print the recent floor's share of the cap
//	aegis size-policy floor-share <pct>       set it (5 to 50, default 33)
//
// Evidence of any incident, events of the last 5 minutes, audit rows and
// settings are never deleted in either mode; that is not configurable. The
// floor share only bounds how much of the cap that 5-minute floor may take
// before size-based retention reports it cannot reach its target.

const sizePolicyUsage = `usage: aegis size-policy [prune|refuse <high%> <low%>]
       aegis size-policy floor-share [<pct>]
Works only while aegis serve is stopped. high% is 10 to 99 and low% is 10
to high%-1 (the default is prune 90 80). The floor share is 5 to 50
(default 33).
`

var errSizePolicyNoDB = errors.New("there is no Security Goblin database in the data directory")

func init() { subcommands["size-policy"] = cmdSizePolicy }

func cmdSizePolicy(ctx context.Context, args []string, cio cliIO) error {
	if len(args) > 0 && args[0] == "floor-share" {
		return cmdFloorShare(ctx, args[1:], cio)
	}
	var set *store.SizePolicy
	switch len(args) {
	case 0:
	case 3:
		mode := store.SizeMode(args[0])
		hi, err1 := strconv.Atoi(args[1])
		lo, err2 := strconv.Atoi(args[2])
		if (mode != store.SizePrune && mode != store.SizeRefuse) || err1 != nil || err2 != nil ||
			hi < store.MinSizePct || hi > store.MaxSizePct || lo < store.MinSizePct || lo >= hi {
			_, _ = io.WriteString(cio.errOut, sizePolicyUsage)
			return errSubUsage
		}
		set = &store.SizePolicy{Mode: mode, HighPct: hi, LowPct: lo}
	default:
		_, _ = io.WriteString(cio.errOut, sizePolicyUsage)
		return errSubUsage
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	st, err := openOffline(ctx, cio)
	if err != nil {
		return err
	}
	defer st.Close()
	if set != nil {
		if err := changeSizePolicy(ctx, st, *set); err != nil {
			return err
		}
	}
	p, err := st.SizePolicy(ctx)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	_, err = fmt.Fprintf(cio.out, "size policy: %s, high %d%%, low %d%%\n", p.Mode, p.HighPct, p.LowPct)
	return err
}

// cmdFloorShare is "aegis size-policy floor-share [<pct>]". A change is
// audited as size_policy.change with mode=floor_share.
func cmdFloorShare(ctx context.Context, args []string, cio cliIO) error {
	set := 0
	switch len(args) {
	case 0:
	case 1:
		n, err := strconv.Atoi(args[0])
		if err != nil || strconv.Itoa(n) != args[0] || n < store.MinFloorSharePct || n > store.MaxFloorSharePct {
			_, _ = io.WriteString(cio.errOut, sizePolicyUsage)
			return errSubUsage
		}
		set = n
	default:
		_, _ = io.WriteString(cio.errOut, sizePolicyUsage)
		return errSubUsage
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	st, err := openOffline(ctx, cio)
	if err != nil {
		return err
	}
	defer st.Close()
	if set != 0 {
		if err := changeFloorShare(ctx, st, set); err != nil {
			return err
		}
	}
	n, err := st.FloorSharePct(ctx)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	_, err = fmt.Fprintf(cio.out, "recent floor share: %d%% of the maximum database size\n", n)
	return err
}

// sizePolicyWriter is what changeSizePolicy needs from the store.
type sizePolicyWriter interface {
	auditWriter
	SetSizePolicyAudited(ctx context.Context, p store.SizePolicy, e store.AuditEntry) error
}

// changeSizePolicy saves p and its audit row together (auditedChange).
func changeSizePolicy(ctx context.Context, st sizePolicyWriter, p store.SizePolicy) error {
	err := auditedChange(ctx, st, web.AuditSizePolicyChange, web.SizePolicyAuditDetail(p, "cli"), "aegis size-policy",
		func(e store.AuditEntry) error { return st.SetSizePolicyAudited(ctx, p, e) })
	if err != nil {
		return fmt.Errorf("saving the size policy: %w", err)
	}
	return nil
}

// floorShareWriter is what changeFloorShare needs from the store.
type floorShareWriter interface {
	auditWriter
	SetFloorSharePctAudited(ctx context.Context, pct int, e store.AuditEntry) error
}

// changeFloorShare saves the floor share and its audit row together
// (auditedChange).
func changeFloorShare(ctx context.Context, st floorShareWriter, pct int) error {
	err := auditedChange(ctx, st, web.AuditSizePolicyChange, floorShareAuditDetail(pct, "cli"), "aegis size-policy floor-share",
		func(e store.AuditEntry) error { return st.SetFloorSharePctAudited(ctx, pct, e) })
	if err != nil {
		return fmt.Errorf("saving the floor share: %w", err)
	}
	return nil
}

// floorShareAuditDetail is the size_policy.change detail of a floor share
// change: mode=floor_share,pct=<n>,via=<cli>.
func floorShareAuditDetail(pct int, via string) string {
	return "mode=floor_share,pct=" + strconv.Itoa(pct) + ",via=" + via
}

// openOffline opens the existing database in the data directory for an
// offline admin command: it never creates one, and refuses while aegis
// serve holds the lock.
func openOffline(ctx context.Context, cio cliIO) (*store.SQLite, error) {
	dir, err := envFrom(cio.environ).dataDir()
	if err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(filepath.Join(dir, store.DBFileName)); err != nil || !fi.Mode().IsRegular() {
		return nil, errSizePolicyNoDB
	}
	st, err := store.Open(ctx, dir)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, errors.New("the database is in use: stop aegis serve first")
		}
		return nil, fmt.Errorf("database: %w", err)
	}
	return st, nil
}
