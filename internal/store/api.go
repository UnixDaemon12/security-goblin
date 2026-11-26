// Package store is Security Goblin's durable SQLite store.
//
// This file is the contract other packages code against. The SQLite
// implementation lives beside it (sqlite.go etc.); tests elsewhere may use
// storetest.Fake. All methods take a context and are safe for concurrent use;
// writes are serialized through one writer.
//
// Contract rules that hold for every method:
//
//   - Limit: every list/page method takes a limit (a Limit field or a limit
//     argument). 0 selects that method's documented default; a value from 1
//     up to the method's maximum is used as given; anything else (negative,
//     or above the maximum) is refused with ErrInvalid, never clamped.
//     Defaults and maximums: ListIncidents 50/MaxIncidentPage,
//     SearchEvents 100/MaxEventPage, IncidentEvidence 100/MaxEvidencePage,
//     ListAudit 100/MaxAuditPage, RecentEvents
//     MaxRecentEvents/MaxRecentEvents.
//   - Returned values are copies; callers may modify them.
//   - Admins: no write may leave the store without an enabled admin once one
//     exists. DeleteUser and UpdateUser refuse it with ErrConflict.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrConflict  = errors.New("conflict")                 // e.g. same event id, different content
	ErrFull      = errors.New("storage quota reached")    // intake must refuse, never evict evidence
	ErrUncertain = errors.New("commit outcome uncertain") // caller must not assume either way
	ErrInvalid   = errors.New("invalid input")
	ErrCorrupt   = errors.New("database failed integrity or schema check")
)

// ---- Ingest ----

// Batch is applied in one transaction: events, findings (grouped into
// incidents), per-source counters. All or nothing.
type Batch struct {
	Events   []event.Event
	Findings []detect.Finding
	Counters []SourceCounter // deltas observed by intake/parsing since last batch
}

type SourceCounter struct {
	Source      string
	Parsed      uint64
	Ignored     uint64
	Unsupported uint64
	Malformed   uint64
	Oversize    uint64
	Dropped     uint64 // backpressure / queue full
	Refused     uint64 // not allowed (wrong peer, bad token)
	LastReceipt time.Time
}

type BatchResult struct {
	Inserted   int
	Duplicates int // same id, same content: idempotent no-op
	Conflicts  int // same id, different content: refused and counted
	// Findings that were already recorded (same RuleID, GroupKey and
	// evidence set) are not duplicated. A finding with no evidence (e.g.
	// source.silent, which fires from Tick) is identified by RuleID, GroupKey
	// and At instead: an identical retransmit is a no-op, a later episode
	// (different At) is recorded. A finding whose every evidence event is
	// already evidence of an incident with the same RuleID and GroupKey is a
	// re-report and is not recorded either. NewIncidents lists incidents
	// opened by this batch.
	NewIncidents []int64
	Updated      []int64 // existing incidents that gained findings
	// Coalesced counts findings that joined an open incident as a repeat
	// (no severity raise, no new subject, within FindingCooldown of its
	// newest finding row, or past MaxFindingRows): they updated the
	// incident's counters and evidence but wrote no finding row (see
	// SQLite.EvidencePolicy).
	Coalesced int
}

// ---- Incidents ----

type Status string

const (
	StatusOpen     Status = "open"
	StatusAck      Status = "acknowledged"
	StatusResolved Status = "resolved"
)

type IncidentSummary struct {
	ID           int64
	RuleID       string
	Title        string
	Severity     detect.Severity // max over findings
	Confidence   detect.Confidence
	Status       Status
	Opened       time.Time
	LastSeen     time.Time
	Findings     int
	Events       int
	Source       string
	Subject      string
	RemoteAddr   string
	SnoozedUntil time.Time // zero = not snoozed; snoozed incidents still update
	// GroupKey is the rule's grouping key (detect.Finding.GroupKey) shared
	// by every finding of the incident. It may hold subject or address text
	// from logs; render it escaped.
	GroupKey string
	// Events counts every evidence event ever linked to the incident,
	// including those later released from its evidence budget.
	//
	// PrunedEvidence counts references of its findings whose event
	// size-based retention had already deleted when the finding was
	// committed (see SQLite.ApplyBatch). For incidents recorded before
	// schema version 5 it also includes released events (the two were
	// one counter then).
	PrunedEvidence int
	// ReleasedEvidence counts evidence events released from protection by
	// the per-incident evidence budget or the global evidence bound (see
	// SQLite.EvidencePolicy). They were not deleted: they stay in event
	// search until size-based retention deletes them, but are no longer
	// in the incident's evidence list.
	ReleasedEvidence int
	// Flood is true for a source's incident flood incident (see
	// SQLite.IncidentRate): FoldedGroups is the distinct groups it folded
	// (at most MaxFloodGroups; that value means at least that many),
	// FoldedFindings the findings it folded.
	Flood          bool
	FoldedGroups   int
	FoldedFindings int
	// AddrOverflow counts findings from a remote address that got no
	// finding row because the incident already has rows from
	// MaxIncidentAddrs distinct addresses.
	AddrOverflow int
	// NewSinceAck counts findings (recorded rows and coalesced ones) that
	// joined the incident while it was acknowledged, since the
	// acknowledgement; any status change sets it back to 0. Above 0 it
	// means "new findings since acknowledged". It does not change what is
	// notified.
	NewSinceAck int
}

type Incident struct {
	IncidentSummary
	FindingsList []FindingRecord
	Notes        []Note
	History      []StatusChange
}

type FindingRecord struct {
	ID       int64
	Finding  detect.Finding // Evidence holds the references whose event is stored
	Recorded time.Time
	// PrunedEvidence counts this finding's evidence references whose event
	// size-based retention had deleted before the finding was committed.
	PrunedEvidence int
	// ReleasedEvidence counts this finding's evidence events released from
	// protection after it was recorded (evidence budget or global bound);
	// they are no longer in its Evidence but stay in event search until
	// size-based retention deletes them. A finding row keeps its first and
	// last evidence event until the global bound must release them.
	ReleasedEvidence int
}

type Note struct {
	ID     int64
	At     time.Time
	Author string // username
	Text   string // <= 4096, stored as typed, rendered escaped
}

type StatusChange struct {
	At     time.Time
	Actor  string
	From   Status
	To     Status
	Reason string
}

type IncidentFilter struct {
	Status         []Status // empty = all
	MinSev         detect.Severity
	Source         string
	RuleID         string
	GroupKey       string // exact match on IncidentSummary.GroupKey; "" = any
	Query          string // substring on subject/remote/title, bounded
	Before         int64  // keyset pagination: id < Before (0 = newest)
	Limit          int    // 0 = 50, 1..MaxIncidentPage, else ErrInvalid
	IncludeSnoozed bool
}

// ---- Change feed ----

// Change-feed sequences are the row ids of findings and of status changes.
// The store has one writer and assigns them inside its write transaction
// with AUTOINCREMENT, so they grow in commit order and are never reused: a
// reader that has seen every id up to N has seen every row committed
// before the row with id N, whatever the row's recorded time says. The
// notifier keeps its position as these sequences (never as a time), so a
// long transaction cannot commit a row behind it.

// MaxChangePage bounds Changes; it is also the default for limit 0.
const MaxChangePage = 1000

// FindingChange is one recorded finding in the change feed.
type FindingChange struct {
	Seq        int64 // the finding's id
	IncidentID int64
	Severity   detect.Severity
	// Raised: the incident had an earlier finding and none of its earlier
	// findings had this severity or higher.
	Raised bool
}

// StatusChangeEntry is one status-history row in the change feed.
type StatusChangeEntry struct {
	Seq        int64 // the status change's id
	IncidentID int64
	At         time.Time
	Actor      string
	From, To   Status
}

// Changes is one page of the change feed, read in one snapshot.
type Changes struct {
	Findings []FindingChange     // ascending Seq
	Status   []StatusChangeEntry // ascending Seq
	// FindingsHigh and StatusHigh are the highest sequence examined: every
	// row with a sequence at or below it (and above the caller's after) is
	// in the page. They equal after when the page is empty.
	FindingsHigh, StatusHigh int64
	// FindingsMore and StatusMore: the page was full; rows above the
	// matching High may exist.
	FindingsMore, StatusMore bool
	// Incidents holds the current summary of every incident named by a
	// Raised finding or by a status change out of resolved, from the same
	// snapshot. An incident deleted by retention is absent.
	Incidents map[int64]IncidentSummary
}

// ---- Events ----

type EventFilter struct {
	Source   string
	Kind     event.Kind
	Subject  string
	Remote   string // exact address or prefix (CIDR)
	Since    time.Time
	Until    time.Time
	BeforeID int64 // keyset pagination on internal row id
	Limit    int   // 0 = 100, 1..MaxEventPage, else ErrInvalid
}

type StoredEvent struct {
	RowID int64
	event.Event
}

// ---- Sources ----

type SourceType string

const (
	SourceSyslogUDP SourceType = "syslog-udp"
	SourceSyslogTCP SourceType = "syslog-tcp"
	SourceSyslogTLS SourceType = "syslog-tls"
	SourceHTTP      SourceType = "http"
	SourceFile      SourceType = "file"
)

// Source is configuration for one log source. Secrets (token) are stored as a
// hash; the plaintext is shown once on creation and never again.
type Source struct {
	ID               string // event.ValidID
	Name             string // display name
	Type             SourceType
	Parsers          []string      // ordered parser names
	AllowCIDRs       []string      // peers allowed to send (udp/tcp/tls); empty = refuse all
	ClientCertSHA256 string        // optional pinned client cert (tls)
	FilePath         string        // file sources only
	TokenHash        []byte        // http sources only; sha256 of token
	ExpectedEvery    time.Duration // for sensor-loss; 0 = none
	Enabled          bool
	Created          time.Time
	Updated          time.Time
}

type SourceStats struct {
	Source      string
	Totals      SourceCounter // lifetime, durable
	LastReceipt time.Time
	Events24h   uint64
}

// ---- Users, tokens, audit ----

type Role string

const (
	RoleAdmin  Role = "admin"
	RoleViewer Role = "viewer"
)

type User struct {
	ID          int64
	Name        string // 1..64 [a-z0-9._-]
	Role        Role
	PassHash    string // encoded PBKDF2 hash (auth package format)
	Disabled    bool
	Created     time.Time
	PasswordSet time.Time
}

type Scope string

const (
	ScopeReadIncidents Scope = "read:incidents"
	ScopeReadCoverage  Scope = "read:coverage"
	ScopeReadEvents    Scope = "read:events"
)

type APIToken struct {
	ID       int64
	Name     string
	Hash     []byte // sha256 of token
	Scopes   []Scope
	Created  time.Time
	LastUsed time.Time
	Expires  time.Time // zero = never
	Revoked  bool
}

type AuditEntry struct {
	ID     int64
	At     time.Time
	Actor  string // username, "token:<name>", "system", or "anonymous"
	Addr   string // client address
	Action string // fixed vocabulary, e.g. "login.fail", "user.create"
	Target string // object id/name, no secrets
	Detail string // short fixed-vocabulary detail, no secrets
}

type AuditFilter struct {
	Action string
	Before int64
	Limit  int // 0 = 100, 1..MaxAuditPage, else ErrInvalid
}

// ---- Settings ----

// Retention is the age and size policy. ApplyRetention keeps the evidence
// of every retained incident: an event linked to any incident still in the
// store (open, acknowledged, or resolved but within ResolvedDays) is never
// deleted, whatever its age or the size pressure. Evidence goes only with
// its incident.
type Retention struct {
	EventDays    int   // events older than this are deleted unless linked to a retained incident
	ResolvedDays int   // resolved incidents (and their evidence) kept this long after resolution
	MaxBytes     int64 // database size cap; at cap, ingest of events returns ErrFull (see SizePolicy for pruning before it); findings-only batches may use FindingsReserve above it
}

type RetentionResult struct {
	EventsDeleted    int64 // by age
	IncidentsDeleted int64
	BytesAfter       int64
	// Size-based retention run at the end (see SQLite.ReclaimSpace);
	// zero values when the store does not implement it.
	SizeEventsDeleted int64
	SizeOutcome       SpaceOutcome
}

// Store is the full contract.
type Store interface {
	// Lifecycle
	Close() error
	Epoch() uint32   // boot epoch assigned at Open
	Lineage() string // random id created with the database; a restore gets a new one

	// Ingest
	ApplyBatch(ctx context.Context, b Batch) (BatchResult, error)
	RecentEvents(ctx context.Context, since time.Time, limit int) ([]StoredEvent, error) // for engine warm-up, receipt order

	// Incidents
	ListIncidents(ctx context.Context, f IncidentFilter) ([]IncidentSummary, error)
	GetIncident(ctx context.Context, id int64) (Incident, error)
	// IncidentEvidence returns the incident's evidence events, newest first
	// (by StoredEvent.RowID). before > 0 is a keyset cursor: only events
	// with RowID < before are returned, so a caller pages by passing the
	// last RowID it received. before < 0 is ErrInvalid.
	IncidentEvidence(ctx context.Context, id, before int64, limit int) ([]StoredEvent, error)
	// SetStatus changes an incident's status. Moving a resolved incident
	// back to open or acknowledged is ErrConflict while another unresolved
	// incident tracks the same rule and group key.
	SetStatus(ctx context.Context, id int64, to Status, actor, reason string) error
	AddNote(ctx context.Context, id int64, author, text string) (Note, error)
	Snooze(ctx context.Context, id int64, until time.Time, actor string) error // zero until = unsnooze
	CountOpen(ctx context.Context) (map[detect.Severity]int, error)

	// Change feed (see Changes). Changes returns up to limit findings with
	// a sequence above afterFinding and up to limit status changes above
	// afterStatus (limit 0 = MaxChangePage; above it or negative, or a
	// negative after, is ErrInvalid). Every lookup is an indexed seek.
	Changes(ctx context.Context, afterFinding, afterStatus int64, limit int) (Changes, error)
	// ChangeSeqAt returns the highest finding and status-change sequences
	// whose recorded time is at or before t (0 when none). It scans the
	// tables once; it exists only to upgrade a time-based position.
	ChangeSeqAt(ctx context.Context, t time.Time) (finding, status int64, err error)
	// ChangeMarks reads the highest finding, status-change and incident
	// ids, and with a non-zero t the at-least-once floors at t, in one
	// snapshot (see SQLite.ChangeMarks).
	ChangeMarks(ctx context.Context, t time.Time) (ChangeMarks, error)

	// Events
	SearchEvents(ctx context.Context, f EventFilter) ([]StoredEvent, error)
	// SearchEventsPage is SearchEvents with the partial-page report: a
	// search may stop at its per-request budget before the page is full
	// (EventPage). Callers that page use it.
	SearchEventsPage(ctx context.Context, f EventFilter) (EventPage, error)

	// Sources
	ListSources(ctx context.Context) ([]Source, error)
	GetSource(ctx context.Context, id string) (Source, error)
	PutSource(ctx context.Context, s Source) error // create or update
	DeleteSource(ctx context.Context, id string) error
	SourceStats(ctx context.Context) ([]SourceStats, error)

	// Users and tokens
	ListUsers(ctx context.Context) ([]User, error)
	GetUser(ctx context.Context, name string) (User, error)
	CreateUser(ctx context.Context, u User) (User, error) // ErrConflict if name exists
	// CreateFirstAdmin creates u (which must have RoleAdmin and not be
	// disabled, else ErrInvalid) only if the store holds no user at all,
	// checked and written in one transaction; otherwise ErrConflict. It is
	// the only safe way to finish first-run setup: two racing setups create
	// exactly one admin.
	CreateFirstAdmin(ctx context.Context, u User) (User, error)
	// UpdateUser updates the user with u.ID. A change that would leave no
	// enabled admin (disabling or demoting the last one) is refused with
	// ErrConflict, as is a rename onto an existing name.
	UpdateUser(ctx context.Context, u User) error
	DeleteUser(ctx context.Context, name string) error // refuses to delete the last enabled admin (ErrConflict)
	UserCount(ctx context.Context) (int, error)
	ListTokens(ctx context.Context) ([]APIToken, error)
	CreateToken(ctx context.Context, t APIToken) (APIToken, error)
	// TokenByHash returns the token with this SHA-256 hash. A revoked token,
	// or one whose Expires is at or before the store clock, is reported as
	// ErrNotFound, exactly like an unknown hash. Callers still check scopes.
	TokenByHash(ctx context.Context, hash []byte) (APIToken, error)
	RevokeToken(ctx context.Context, id int64) error
	TouchToken(ctx context.Context, id int64, at time.Time) error

	// Audit (append-only; no update/delete path exists)
	Audit(ctx context.Context, e AuditEntry) error
	ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error)

	// Settings: small typed key/value; secrets never stored here (sealed vault)
	GetSetting(ctx context.Context, key string) (string, bool, error)
	PutSetting(ctx context.Context, key, value string) error
	Retention(ctx context.Context) (Retention, error)
	SetRetention(ctx context.Context, r Retention) error

	// Maintenance. ApplyRetention keeps the evidence of every retained
	// incident (see Retention); audit rows are never deleted.
	ApplyRetention(ctx context.Context, now time.Time) (RetentionResult, error)
	Backup(ctx context.Context, destPath string) error // VACUUM INTO + integrity_check on the copy
	SizeBytes(ctx context.Context) (int64, error)
}

// Maintenance is the offline backup/restore contract. It works on files, not
// on an open Store: RestoreCheck never modifies its input, and Restore must
// run while no process has the target data directory open (it takes the
// directory lock). Package functions RestoreCheck and Restore implement it;
// use Files.
type Maintenance interface {
	// RestoreCheck validates a backup file (regular file, Security Goblin
	// application id, known schema, integrity and foreign-key checks) and
	// describes it in a BackupInfo. It never repairs.
	RestoreCheck(ctx context.Context, path string) (BackupInfo, error)
	// Restore copies a validated backup into an empty data directory with a
	// new lineage id and returns that lineage.
	Restore(ctx context.Context, backupPath, dir string) (string, error)
}

// Files implements Maintenance with the package functions.
type Files struct{}

var _ Maintenance = Files{}

func (Files) RestoreCheck(ctx context.Context, path string) (BackupInfo, error) {
	return RestoreCheck(ctx, path)
}

func (Files) Restore(ctx context.Context, backupPath, dir string) (string, error) {
	return Restore(ctx, backupPath, dir)
}
