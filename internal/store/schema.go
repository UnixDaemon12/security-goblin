package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
)

// applicationID marks a Security Goblin database in the SQLite header ("SGob").
const applicationID = 0x53476f62

// minSQLiteVersion is the oldest engine accepted (STRICT tables need 3.37).
const minSQLiteVersion = 3037000

// migrations are forward-only. Each runs in its own IMMEDIATE transaction
// together with the schema_migrations row and PRAGMA user_version update.
// Never edit a released migration; append a new one.
var migrations = []string{
	// 1: initial v1 schema.
	`
CREATE TABLE schema_migrations(
 version INTEGER PRIMARY KEY,
 applied INTEGER NOT NULL,
 sqlite_version TEXT NOT NULL CHECK(length(sqlite_version) BETWEEN 1 AND 32)
) STRICT;

CREATE TABLE meta(
 id INTEGER PRIMARY KEY CHECK(id=1),
 lineage TEXT NOT NULL CHECK(length(lineage)=32),
 epoch INTEGER NOT NULL CHECK(epoch BETWEEN 0 AND 4294967295),
 created INTEGER NOT NULL,
 restored_from TEXT NOT NULL DEFAULT '' CHECK(length(restored_from) IN (0,32))
) STRICT;

CREATE TABLE events(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 source TEXT NOT NULL CHECK(length(source) BETWEEN 1 AND 64),
 source_event_id TEXT NOT NULL CHECK(length(source_event_id) BETWEEN 1 AND 64),
 content_hash BLOB NOT NULL CHECK(length(content_hash)=32),
 kind TEXT NOT NULL CHECK(length(kind) BETWEEN 1 AND 32),
 outcome INTEGER NOT NULL CHECK(outcome BETWEEN 0 AND 2),
 action INTEGER NOT NULL CHECK(action BETWEEN 0 AND 2),
 observed_s INTEGER,
 observed_ns INTEGER CHECK(observed_ns IS NULL OR observed_ns BETWEEN 0 AND 999999999),
 received INTEGER NOT NULL,
 host TEXT NOT NULL CHECK(length(CAST(host AS BLOB))<=128),
 app TEXT NOT NULL CHECK(length(CAST(app AS BLOB))<=128),
 subject TEXT NOT NULL CHECK(length(CAST(subject AS BLOB))<=128),
 remote_addr TEXT NOT NULL CHECK(length(remote_addr)<=64),
 remote_ip BLOB CHECK(remote_ip IS NULL OR length(remote_ip) IN (5,17)),
 remote_port INTEGER NOT NULL CHECK(remote_port BETWEEN 0 AND 65535),
 local_addr TEXT NOT NULL CHECK(length(local_addr)<=64),
 local_port INTEGER NOT NULL CHECK(local_port BETWEEN 0 AND 65535),
 protocol TEXT NOT NULL CHECK(length(CAST(protocol AS BLOB))<=128),
 parser TEXT NOT NULL CHECK(length(parser) BETWEEN 1 AND 64),
 parser_version INTEGER NOT NULL CHECK(parser_version BETWEEN 1 AND 65535),
 attrs TEXT NOT NULL CHECK(length(CAST(attrs AS BLOB))<=8192),
 raw_sha256 BLOB NOT NULL CHECK(length(raw_sha256)=32),
 raw BLOB CHECK(raw IS NULL OR length(raw)<=8192),
 UNIQUE(source, source_event_id)
) STRICT;
CREATE INDEX events_source ON events(source, id);
CREATE INDEX events_source_received ON events(source, received);
CREATE INDEX events_received ON events(received);
CREATE INDEX events_kind ON events(kind, id);
CREATE INDEX events_subject ON events(subject, id);
CREATE INDEX events_remote ON events(remote_ip, id);
CREATE TRIGGER events_immutable BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events are immutable'); END;
-- Identity can never be replaced, not even by INSERT OR REPLACE or an
-- explicit row id: such inserts are silently skipped (changes()=0), which the
-- store reports as a duplicate or conflict.
CREATE TRIGGER events_identity BEFORE INSERT ON events
WHEN EXISTS(SELECT 1 FROM events WHERE source=NEW.source AND source_event_id=NEW.source_event_id)
 OR EXISTS(SELECT 1 FROM events WHERE id=NEW.id)
BEGIN SELECT RAISE(IGNORE); END;

CREATE TABLE incidents(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 rule_id TEXT NOT NULL CHECK(length(rule_id) BETWEEN 1 AND 64),
 group_key TEXT NOT NULL CHECK(length(CAST(group_key AS BLOB)) BETWEEN 1 AND 256),
 title TEXT NOT NULL CHECK(length(CAST(title AS BLOB)) BETWEEN 1 AND 256),
 status TEXT NOT NULL CHECK(status IN ('open','acknowledged','resolved')),
 severity INTEGER NOT NULL CHECK(severity BETWEEN 1 AND 5),
 confidence INTEGER NOT NULL CHECK(confidence BETWEEN 1 AND 3),
 opened INTEGER NOT NULL,
 last_seen INTEGER NOT NULL,
 resolved_at INTEGER NOT NULL DEFAULT 0,
 snoozed_until INTEGER NOT NULL DEFAULT 0,
 findings INTEGER NOT NULL DEFAULT 0 CHECK(findings>=0),
 events INTEGER NOT NULL DEFAULT 0 CHECK(events>=0),
 source TEXT NOT NULL CHECK(length(source)<=64),
 subject TEXT NOT NULL CHECK(length(CAST(subject AS BLOB))<=128),
 remote_addr TEXT NOT NULL CHECK(length(remote_addr)<=64)
) STRICT;
CREATE INDEX incidents_group ON incidents(rule_id, group_key, id);
CREATE INDEX incidents_status ON incidents(status, id);
CREATE INDEX incidents_resolved ON incidents(status, resolved_at);
CREATE INDEX incidents_rule ON incidents(rule_id, id);
CREATE INDEX incidents_source ON incidents(source, id);
CREATE INDEX incidents_severity ON incidents(severity, id);

CREATE TABLE findings(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
 rule_id TEXT NOT NULL CHECK(length(rule_id) BETWEEN 1 AND 64),
 revision INTEGER NOT NULL CHECK(revision BETWEEN 0 AND 65535),
 severity INTEGER NOT NULL CHECK(severity BETWEEN 1 AND 5),
 confidence INTEGER NOT NULL CHECK(confidence BETWEEN 1 AND 3),
 group_key TEXT NOT NULL CHECK(length(CAST(group_key AS BLOB)) BETWEEN 1 AND 256),
 title TEXT NOT NULL CHECK(length(CAST(title AS BLOB)) BETWEEN 1 AND 256),
 at INTEGER NOT NULL,
 source TEXT NOT NULL CHECK(length(source)<=64),
 subject TEXT NOT NULL CHECK(length(CAST(subject AS BLOB))<=128),
 remote_addr TEXT NOT NULL CHECK(length(remote_addr)<=64),
 count INTEGER NOT NULL CHECK(count>=0),
 evidence_hash BLOB NOT NULL CHECK(length(evidence_hash)=32),
 recorded INTEGER NOT NULL,
 UNIQUE(rule_id, group_key, evidence_hash)
) STRICT;
CREATE INDEX findings_incident ON findings(incident_id, id);
CREATE TRIGGER findings_immutable BEFORE UPDATE ON findings
BEGIN SELECT RAISE(ABORT, 'findings are immutable'); END;

CREATE TABLE finding_events(
 finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE RESTRICT,
 ord INTEGER NOT NULL CHECK(ord BETWEEN 0 AND 15),
 event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE RESTRICT,
 PRIMARY KEY(finding_id, ord)
) WITHOUT ROWID, STRICT;
CREATE INDEX finding_events_event ON finding_events(event_id);

CREATE TABLE incident_events(
 incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
 event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE RESTRICT,
 PRIMARY KEY(incident_id, event_id)
) WITHOUT ROWID, STRICT;
CREATE INDEX incident_events_event ON incident_events(event_id);

CREATE TABLE notes(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
 at INTEGER NOT NULL,
 author TEXT NOT NULL CHECK(length(CAST(author AS BLOB)) BETWEEN 1 AND 128),
 text TEXT NOT NULL CHECK(length(CAST(text AS BLOB)) BETWEEN 1 AND 4096)
) STRICT;
CREATE INDEX notes_incident ON notes(incident_id, id);

CREATE TABLE status_changes(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
 at INTEGER NOT NULL,
 actor TEXT NOT NULL CHECK(length(CAST(actor AS BLOB)) BETWEEN 1 AND 128),
 from_status TEXT NOT NULL CHECK(from_status IN ('open','acknowledged','resolved')),
 to_status TEXT NOT NULL CHECK(to_status IN ('open','acknowledged','resolved')),
 reason TEXT NOT NULL CHECK(length(CAST(reason AS BLOB))<=1024)
) STRICT;
CREATE INDEX status_changes_incident ON status_changes(incident_id, id);

CREATE TABLE sources(
 id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 64),
 name TEXT NOT NULL CHECK(length(CAST(name AS BLOB)) BETWEEN 1 AND 128),
 type TEXT NOT NULL CHECK(type IN ('syslog-udp','syslog-tcp','syslog-tls','http','file')),
 parsers TEXT NOT NULL CHECK(length(parsers)<=2048),
 allow_cidrs TEXT NOT NULL CHECK(length(allow_cidrs)<=8192),
 client_cert_sha256 TEXT NOT NULL CHECK(length(client_cert_sha256) IN (0,64)),
 file_path TEXT NOT NULL CHECK(length(CAST(file_path AS BLOB))<=4096),
 token_hash BLOB CHECK(token_hash IS NULL OR length(token_hash)=32),
 expected_every INTEGER NOT NULL CHECK(expected_every>=0),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 created INTEGER NOT NULL,
 updated INTEGER NOT NULL
) WITHOUT ROWID, STRICT;

CREATE TABLE source_counters(
 source TEXT PRIMARY KEY CHECK(length(source)<=64),
 parsed INTEGER NOT NULL DEFAULT 0 CHECK(parsed>=0),
 ignored INTEGER NOT NULL DEFAULT 0 CHECK(ignored>=0),
 unsupported INTEGER NOT NULL DEFAULT 0 CHECK(unsupported>=0),
 malformed INTEGER NOT NULL DEFAULT 0 CHECK(malformed>=0),
 oversize INTEGER NOT NULL DEFAULT 0 CHECK(oversize>=0),
 dropped INTEGER NOT NULL DEFAULT 0 CHECK(dropped>=0),
 refused INTEGER NOT NULL DEFAULT 0 CHECK(refused>=0),
 last_receipt INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID, STRICT;

CREATE TABLE users(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL UNIQUE CHECK(length(name) BETWEEN 1 AND 64),
 role TEXT NOT NULL CHECK(role IN ('admin','viewer')),
 pass_hash TEXT NOT NULL CHECK(length(pass_hash) BETWEEN 1 AND 512),
 disabled INTEGER NOT NULL CHECK(disabled IN (0,1)),
 created INTEGER NOT NULL,
 password_set INTEGER NOT NULL
) STRICT;

CREATE TABLE api_tokens(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL CHECK(length(CAST(name AS BLOB)) BETWEEN 1 AND 64),
 hash BLOB NOT NULL UNIQUE CHECK(length(hash)=32),
 scopes TEXT NOT NULL CHECK(length(scopes)<=256),
 created INTEGER NOT NULL,
 last_used INTEGER NOT NULL DEFAULT 0,
 expires INTEGER NOT NULL DEFAULT 0,
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1))
) STRICT;

CREATE TABLE audit(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 at INTEGER NOT NULL,
 actor TEXT NOT NULL CHECK(length(CAST(actor AS BLOB)) BETWEEN 1 AND 128),
 addr TEXT NOT NULL CHECK(length(CAST(addr AS BLOB))<=64),
 action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 64),
 target TEXT NOT NULL CHECK(length(CAST(target AS BLOB))<=256),
 detail TEXT NOT NULL CHECK(length(CAST(detail AS BLOB))<=256)
) STRICT;
CREATE INDEX audit_action ON audit(action, id);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER audit_no_replace BEFORE INSERT ON audit
WHEN EXISTS(SELECT 1 FROM audit WHERE id=NEW.id)
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;

CREATE TABLE settings(
 key TEXT PRIMARY KEY CHECK(length(key) BETWEEN 1 AND 64),
 value TEXT NOT NULL CHECK(length(CAST(value AS BLOB))<=4096),
 updated INTEGER NOT NULL
) WITHOUT ROWID, STRICT;

CREATE TABLE retention_policy(
 id INTEGER PRIMARY KEY CHECK(id=1),
 event_days INTEGER NOT NULL CHECK(event_days BETWEEN 1 AND 3650),
 resolved_days INTEGER NOT NULL CHECK(resolved_days BETWEEN 1 AND 3650),
 max_bytes INTEGER NOT NULL CHECK(max_bytes>=0)
) STRICT;
`,
	// 2: rollups for fast coverage counts and time-range search (v1 perf).
	// event_minutes holds stored events per source and receipt minute; it
	// is maintained by ApplyBatch and, on delete, by events_minutes_delete,
	// so it always equals a count over events. event_blocks is a zone map:
	// for every block of 4096 row ids it holds a range that contains the
	// receipt time of every event in that block (deletes may leave it
	// wider, never narrower). events_source_received is no longer needed
	// (Events24h reads event_minutes). Existing rows are backfilled by
	// backfillRollups in the same transaction.
	`
DROP INDEX events_source_received;
CREATE TABLE event_minutes(
 source TEXT NOT NULL CHECK(length(source) BETWEEN 1 AND 64),
 minute INTEGER NOT NULL CHECK(minute>=0),
 n INTEGER NOT NULL CHECK(n>=0),
 PRIMARY KEY(source, minute)
) WITHOUT ROWID, STRICT;
CREATE TABLE event_blocks(
 block INTEGER PRIMARY KEY CHECK(block>=0),
 min_received INTEGER NOT NULL,
 max_received INTEGER NOT NULL CHECK(max_received>=min_received)
) STRICT;
CREATE TRIGGER events_minutes_delete AFTER DELETE ON events
BEGIN
 UPDATE event_minutes SET n=n-1 WHERE source=OLD.source AND minute=OLD.received/60000000000 AND n>0;
 DELETE FROM event_minutes WHERE source=OLD.source AND minute=OLD.received/60000000000 AND n=0;
END;
`,
	// 3: change feed for the notifier (v1 R4-DATA-03). Findings and status
	// changes are read in id order (their primary keys; ids are assigned in
	// commit order by the single writer). Whether a finding raised its
	// incident's severity is answered by at most five seeks on
	// (incident_id, severity, id), never by reading an incident's findings.
	`
CREATE INDEX findings_incident_sev ON findings(incident_id, severity, id);
`,
	// 4: evidence removed by size-based retention before the finding citing
	// it committed (v6 RS-2). The finding is recorded with the references
	// that survive; pruned_evidence counts the ones size retention had
	// already deleted, per finding and summed per incident, so the gap is
	// shown instead of the finding being refused.
	`
ALTER TABLE incidents ADD COLUMN pruned_evidence INTEGER NOT NULL DEFAULT 0 CHECK(pruned_evidence>=0);
ALTER TABLE findings ADD COLUMN pruned_evidence INTEGER NOT NULL DEFAULT 0 CHECK(pruned_evidence BETWEEN 0 AND 16);
`,
	// 5: evidence the store can never be filled with (v9, ER-1..ER-5,
	// BN-2; see evidence.go).
	//   - incidents.released_evidence: evidence released from protection
	//     (per-incident budget or global bound), separate from
	//     pruned_evidence (deleted by size retention before the finding
	//     was stored). Older incidents keep their mixed pruned count.
	//   - incidents.flood, folded_groups, folded_findings: the per-source
	//     incident flood fold (one flood incident per source and rule).
	//   - incidents.addrs, addr_overflow: distinct remote addresses with a
	//     finding row, and findings past MaxIncidentAddrs that were
	//     coalesced; findings_remote makes incident search by address
	//     match the addresses of an incident's findings.
	//   - incident_events.anchor: the first and last evidence event of a
	//     recorded finding row, kept by the evidence budget.
	//   - finding_released: per finding row, evidence links released from
	//     protection (finding rows are immutable).
	//   - coalesced_seen: bounded record of coalesced findings' evidence
	//     hashes, so a replay is recognised.
	//   - flood_groups: bounded record of the group keys a flood incident
	//     folded, for its distinct group count.
	//   - incidents_rate: the per-source new-incident count;
	//     findings_subject: the coalescing subject check is one seek (a
	//     flood incident gains a row per new subject).
	`
ALTER TABLE incidents ADD COLUMN released_evidence INTEGER NOT NULL DEFAULT 0 CHECK(released_evidence>=0);
ALTER TABLE incidents ADD COLUMN flood INTEGER NOT NULL DEFAULT 0 CHECK(flood IN (0,1));
ALTER TABLE incidents ADD COLUMN folded_groups INTEGER NOT NULL DEFAULT 0 CHECK(folded_groups>=0);
ALTER TABLE incidents ADD COLUMN folded_findings INTEGER NOT NULL DEFAULT 0 CHECK(folded_findings>=0);
ALTER TABLE incidents ADD COLUMN addrs INTEGER NOT NULL DEFAULT 0 CHECK(addrs>=0);
ALTER TABLE incidents ADD COLUMN addr_overflow INTEGER NOT NULL DEFAULT 0 CHECK(addr_overflow>=0);
ALTER TABLE incidents ADD COLUMN seen_n INTEGER NOT NULL DEFAULT 0 CHECK(seen_n>=0);
CREATE INDEX incidents_rate ON incidents(source, rule_id, flood, opened);
CREATE INDEX findings_remote ON findings(remote_addr, incident_id);
CREATE INDEX findings_subject ON findings(incident_id, subject);
ALTER TABLE incident_events ADD COLUMN anchor INTEGER NOT NULL DEFAULT 0 CHECK(anchor IN (0,1));
CREATE TABLE finding_released(
 finding_id INTEGER PRIMARY KEY REFERENCES findings(id) ON DELETE RESTRICT,
 n INTEGER NOT NULL CHECK(n>=0)
) STRICT;
CREATE TABLE coalesced_seen(
 id INTEGER PRIMARY KEY,
 incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
 key BLOB NOT NULL UNIQUE CHECK(length(key)=16)
) STRICT;
CREATE INDEX coalesced_seen_incident ON coalesced_seen(incident_id, id);
CREATE TABLE flood_groups(
 incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
 key BLOB NOT NULL CHECK(length(key)=16),
 PRIMARY KEY(incident_id, key)
) WITHOUT ROWID, STRICT;
UPDATE incidents SET addrs=(SELECT count(DISTINCT remote_addr) FROM findings f WHERE f.incident_id=incidents.id AND f.remote_addr<>'');
UPDATE incident_events SET anchor=1 WHERE EXISTS(SELECT 1 FROM finding_events fe JOIN findings f ON f.id=fe.finding_id
 WHERE fe.event_id=incident_events.event_id AND f.incident_id=incident_events.incident_id
 AND (fe.ord=0 OR fe.ord=(SELECT max(x.ord) FROM finding_events x WHERE x.finding_id=fe.finding_id)));
`,
	// 6: findings that joined an incident while it was acknowledged, since
	// the acknowledgement (v17 RC-ENG-8). Any status change sets it back to
	// 0. It marks "new findings since acknowledged" in the list, the detail
	// and the API; notification behaviour is unchanged.
	// incidents_sev_status: the global evidence bound's whole-incident
	// phases release by severity, then status (resolved, acknowledged,
	// open), then id (RC-STORE-3).
	`
ALTER TABLE incidents ADD COLUMN ack_new INTEGER NOT NULL DEFAULT 0 CHECK(ack_new>=0);
CREATE INDEX incidents_sev_status ON incidents(severity, status, id);
`,
}

// migrationData runs Go data steps for a migration, after its SQL and in
// the same transaction.
var migrationData = map[int]func(context.Context, *sql.Tx) error{
	2: backfillRollups,
}

// schemaVersion is the newest schema this build understands.
func schemaVersion() int { return len(migrations) }

// schemaRow is one user object from sqlite_schema.
type schemaRow struct{ typ, name, tbl, sql string }

func readSchema(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) ([]schemaRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT type, name, tbl_name, coalesce(sql,'') FROM sqlite_schema WHERE name NOT LIKE 'sqlite\_%' ESCAPE '\' ORDER BY type, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []schemaRow
	for rows.Next() {
		var r schemaRow
		if err := rows.Scan(&r.typ, &r.name, &r.tbl, &r.sql); err != nil {
			return nil, err
		}
		r.sql = strings.Join(strings.Fields(r.sql), " ")
		out = append(out, r)
		if len(out) > 1024 {
			return nil, fmt.Errorf("%w: too many schema objects", ErrCorrupt)
		}
	}
	return out, rows.Err()
}

var (
	expectedOnce   sync.Once
	expectedRows   []schemaRow
	expectedSchErr error
)

// expectedSchema builds the schema produced by all migrations in a private
// in-memory database so Open can compare the file's schema object by object.
// This detects dropped or altered triggers, indexes and tables; it does not
// detect data tampering.
func expectedSchema(_ context.Context) ([]schemaRow, error) {
	expectedOnce.Do(func() {
		ctx := context.Background() // result is cached; never bind it to a caller deadline
		c := &connector{drv: newDriver(), dsn: "file:sg-expected?mode=memory&_defensive=1&_dqs=0"}
		db := sql.OpenDB(c)
		defer db.Close()
		db.SetMaxOpenConns(1)
		for _, m := range migrations {
			if _, err := db.ExecContext(ctx, m); err != nil {
				expectedSchErr = fmt.Errorf("store: build expected schema: %w", err)
				return
			}
		}
		expectedRows, expectedSchErr = readSchema(ctx, db)
	})
	return expectedRows, expectedSchErr
}

func sameSchema(a, b []schemaRow) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
