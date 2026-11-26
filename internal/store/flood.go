package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
	"unicode/utf8"
)

// Incident flood fold, address rows and replay record (v9, ER-1, ER-2,
// ER-5).
//
// Incident flood fold: anyone who can send syslog to a source can make one
// incident per made-up account name or address (five forged failures
// each). A rule may open at most IncidentRate new incidents per hour for
// one source (Finding.Source; "" for multi-source findings). Beyond it, a
// finding that would open a new incident joins that source's flood
// incident for the rule instead (IncidentSummary.Flood): one incident per
// source and rule, titled "Incident flood: " and the rule's title, which
// keeps counting (Findings, Events) and records how many distinct groups
// it folded (FoldedGroups, exact up to MaxFloodGroups, then reported as at
// least that many) and how many findings (FoldedFindings). Its evidence is
// bounded by the evidence budget like any incident. The cap is per rule,
// so a flood of one rule never folds another rule's findings: a high or
// critical detection of a different rule from the same source still opens
// its own incident. Incidents already open for a group keep receiving that
// group's findings. The flood incident is announced like any new incident,
// and its severity is the highest of what it folded. Evidence-free findings
// (source.silent, one per configured source) are not folded: no log line
// can make one.
//
// Address rows: a finding that joins an incident from a remote address no
// finding row of the incident has always gets its own finding row (not
// coalesced), for up to MaxIncidentAddrs distinct addresses per incident;
// beyond that it is coalesced and counted (IncidentSummary.AddrOverflow).
// Incident search by address (IncidentFilter.Query holding an address)
// also matches the addresses of an incident's finding rows (indexed).
//
// Replay record: the evidence hash of every coalesced finding is recorded
// (coalesced_seen, MaxCoalescedSeen to MaxCoalescedSeen+coalescedTrim per
// incident, oldest dropped first), so a replay of it (a warm-up re-report, a repeated Tick summary)
// is recognised even when its references were released or deleted.
//
// Not guaranteed: a replay of a coalesced finding older than the newest
// MaxCoalescedSeen (to MaxCoalescedSeen+coalescedTrim) of its incident, or a re-report with a different set of
// evidence whose events are no longer linked, is counted again. A flood
// incident's distinct group count stops at MaxFloodGroups.

// Incident rate bounds and default (new incidents per source per rule per
// hour). The bounds are safety guarantees; the value is a setting.
const (
	DefaultIncidentRate = 120
	MinIncidentRate     = 10
	MaxIncidentRate     = 100000
	incidentRateWindow  = time.Hour
)

// Per-incident bounds of the address rows, the replay record and the
// flood group count.
const (
	MaxIncidentAddrs = 256
	MaxCoalescedSeen = 4096
	MaxFloodGroups   = 4096
)

const settingIncidentRate = reservedSettingPrefix + "incident_rate"

// floodTitlePrefix starts the title of a flood incident.
const floodTitlePrefix = "Incident flood: "

// IncidentRate returns the most new incidents one rule may open per hour
// for one source before new groups fold into the source's flood incident.
// Default DefaultIncidentRate; a stored value that does not validate reads
// as the default.
func (s *SQLite) IncidentRate(context.Context) (int, error) {
	if s.closed.Load() {
		return 0, ErrClosed
	}
	return s.incidentRate(), nil
}

func (s *SQLite) incidentRate() int {
	if v := int(s.incRate.Load()); v >= MinIncidentRate && v <= MaxIncidentRate {
		return v
	}
	return DefaultIncidentRate
}

// SetIncidentRateAudited sets IncidentRate (MinIncidentRate..MaxIncidentRate)
// and appends the audit row e in the same transaction: if either fails,
// nothing changes.
func (s *SQLite) SetIncidentRateAudited(ctx context.Context, n int, e AuditEntry) error {
	if n < MinIncidentRate || n > MaxIncidentRate {
		return fmt.Errorf("%w: incident rate", ErrInvalid)
	}
	return s.setSettingAudited(ctx, settingIncidentRate, strconv.Itoa(n), "set incident rate", e,
		func() { s.incRate.Store(int32(n)) })
}

// setIncidentRate sets IncidentRate without an audit row (tests).
func (s *SQLite) setIncidentRate(ctx context.Context, n int) error {
	if n < MinIncidentRate || n > MaxIncidentRate {
		return fmt.Errorf("%w: incident rate", ErrInvalid)
	}
	return s.writeThen(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`, settingIncidentRate, strconv.Itoa(n), s.now().UnixNano())
		return classify(err, "set incident rate")
	}, func() { s.incRate.Store(int32(n)) })
}

// loadIncidentRate reads the stored incident rate (Open).
func (s *SQLite) loadIncidentRate(ctx context.Context) error {
	var v string
	err := s.w.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, settingIncidentRate).Scan(&v)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return classify(err, "read incident rate")
	default:
		if n, err := strconv.Atoi(v); err == nil && n >= MinIncidentRate && n <= MaxIncidentRate {
			s.incRate.Store(int32(n))
		}
	}
	return nil
}

// hashKey is a 128-bit key over length-prefixed parts.
func hashKey(parts ...[]byte) []byte {
	h := sha256.New()
	var l [4]byte
	for _, p := range parts {
		l[0], l[1], l[2], l[3] = byte(len(p)>>24), byte(len(p)>>16), byte(len(p)>>8), byte(len(p))
		h.Write(l[:])
		h.Write(p)
	}
	return h.Sum(nil)[:16]
}

// seenKey identifies a coalesced finding (rule, group, evidence hash).
func seenKey(rule, group string, evidence [32]byte) []byte {
	return hashKey([]byte(rule), []byte(group), evidence[:])
}

// floodGroupKey is a flood incident's group key (shown, never matched by
// a finding: lookups of ordinary incidents exclude flood incidents).
func floodGroupKey(source string) string {
	if source == "" {
		return "flood:multi-source"
	}
	return "flood:" + source
}

// floodTitle is a flood incident's title: the prefix and the rule's
// title, cut to the title bound on a character boundary.
func floodTitle(title string) string {
	t := floodTitlePrefix + title
	for len(t) > maxTitle {
		_, size := utf8.DecodeLastRuneInString(t)
		t = t[:len(t)-size]
	}
	return t
}

// incidentsOverRate reports whether rule has opened IncidentRate or more
// ordinary incidents for source in the hour before at, that is opened in
// (at-1h, at] (index walk of at most rate entries). The upper bound keeps
// incidents stamped while the host clock ran ahead from counting as recent
// after the clock is corrected (RC-ENG-3).
func incidentsOverRate(ctx context.Context, tx *sql.Tx, source, rule string, at int64, rate int) (bool, error) {
	var n int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM incidents WHERE source=? AND rule_id=? AND flood=0 AND opened>? AND opened<=? LIMIT ?)`,
		source, rule, at-incidentRateWindow.Nanoseconds(), at, rate).Scan(&n); err != nil {
		return false, classify(err, "count new incidents")
	}
	return n >= int64(rate), nil
}
