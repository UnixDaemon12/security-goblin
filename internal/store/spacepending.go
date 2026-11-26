package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// settingSpaceQuietReleased holds the evidence links released by size runs
// whose audit row was rate-limited away (auditSpace) and not yet counted
// in a committed retention.size row (R12-6: they were kept only in memory
// and cleared before an audit write whose error was discarded, so a failed
// write or a stop lost them from the audit log). It is set after each such
// run, cleared in the same transaction as the row that counts it, read at
// Open, and written out in a final row at Close.
const settingSpaceQuietReleased = reservedSettingPrefix + "space_quiet_released"

// putSetting upserts a reserved setting in tx.
func (s *SQLite) putSettingTx(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`, key, value, s.now().UnixNano())
	return classify(err, "space audit")
}

// loadQuietReleased reads the pending count at Open (a missing, malformed
// or negative value counts as 0: it is an audit carry-over, never policy).
func (s *SQLite) loadQuietReleased(ctx context.Context) error {
	var v string
	err := s.w.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, settingSpaceQuietReleased).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return classify(err, "read space audit carry-over")
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
		s.spaceQuietReleased = n
	}
	return nil
}

// auditSpaceRow finishes auditSpace for one run: it adds the run's
// released links to the pending count; a run whose row is rate-limited
// away (skip) persists the new count (best effort: on failure it stays in
// memory and is persisted with the next run or written at Close). Any
// other run writes its retention.size row counting every pending link and
// clears the persisted count in the same transaction; the count in memory
// is lowered only after that commit. A commit with an unknown outcome
// keeps it: the next row may count those links twice, but none goes
// unaudited.
func (s *SQLite) auditSpaceRow(now time.Time, res *SpaceResult, skip bool) {
	s.msMu.Lock()
	s.spaceQuietReleased += res.EvidenceReleased
	pending := s.spaceQuietReleased
	s.msMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if skip {
		if res.EvidenceReleased > 0 {
			_ = s.write(ctx, func(tx *sql.Tx) error {
				return s.putSettingTx(ctx, tx, settingSpaceQuietReleased, strconv.FormatInt(pending, 10))
			})
		}
		return
	}
	e, err := s.checkAudit(AuditEntry{At: now, Actor: "system", Action: "retention.size", Detail: spaceAuditDetail(res, pending)})
	if err != nil {
		return
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		if err := insertAudit(ctx, tx, e); err != nil {
			return err
		}
		if pending == res.EvidenceReleased {
			return nil // nothing was carried over: no setting to clear
		}
		return s.putSettingTx(ctx, tx, settingSpaceQuietReleased, "0")
	})
	if err == nil {
		s.msMu.Lock()
		s.spaceQuietReleased -= pending
		s.msMu.Unlock()
	}
}

// flushQuietReleasedLocked writes, at Close, one retention.size row
// (result=stop) counting the pending released links, and clears the
// persisted count, in one transaction. It runs with the writer lock held;
// on failure the persisted count stays for the next Open.
func (s *SQLite) flushQuietReleasedLocked() {
	s.msMu.Lock()
	pending := s.spaceQuietReleased
	s.msMu.Unlock()
	if pending <= 0 || s.w == nil || s.corrupt.Load() {
		return
	}
	e, err := s.checkAudit(AuditEntry{Actor: "system", Action: "retention.size",
		Detail: "result=stop released=" + strconv.FormatInt(pending, 10)})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	if err := insertAudit(ctx, tx, e); err != nil {
		_ = tx.Rollback()
		return
	}
	if err := s.putSettingTx(ctx, tx, settingSpaceQuietReleased, "0"); err != nil {
		_ = tx.Rollback()
		return
	}
	if tx.Commit() == nil {
		s.msMu.Lock()
		s.spaceQuietReleased -= pending
		s.msMu.Unlock()
	}
}
