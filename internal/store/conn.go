package store

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// connRole selects the PRAGMA set applied and verified on a new connection.
type connRole uint8

const (
	roleWriter connRole = iota + 1 // the single read-write connection
	roleReader                     // pooled query_only readers
	roleSnap                       // one-off read connection for VACUUM INTO (not query_only)
	roleCheck                      // read-only/immutable connection to a backup file
	roleCkpt                       // the background WAL checkpointer's connection (checkpoint.go)
	roleProbe                      // read-only (not immutable) connection that reads the format before any write (format.go)
)

const (
	busyTimeoutMS    = 5000
	journalSizeLimit = 64 << 20
	writerCacheKiB   = 32 << 10 // 32 MiB
)

// connector opens modernc.org/sqlite connections and applies and verifies the
// required PRAGMAs on every one of them before database/sql may use it. A
// connection whose PRAGMAs do not read back as set is closed and refused.
type connector struct {
	drv  *sqlite.Driver
	dsn  string
	role connRole
}

func newConnector(path string, role connRole) *connector {
	q := url.Values{}
	switch role {
	case roleWriter:
		q.Set("mode", "rw")
		q.Set("_txlock", "immediate")
	case roleReader, roleSnap, roleCkpt:
		q.Set("mode", "rw") // WAL readers need the -shm; query_only guards writes
	case roleCheck:
		q.Set("mode", "ro")
		q.Set("immutable", "1")
	case roleProbe:
		q.Set("mode", "ro")
	}
	q.Set("_defensive", "1")
	q.Set("_dqs", "0")
	u := url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}
	// url.URL renders "file:///abs"; SQLite accepts that form.
	return &connector{drv: newDriver(), dsn: u.String(), role: role}
}

// newDriver returns a private driver instance so no process-wide hooks or
// registrations of other packages apply to the store's connections.
func newDriver() *sqlite.Driver { return &sqlite.Driver{} }

func (c *connector) Driver() driver.Driver { return c.drv }

func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.drv.Open(c.dsn)
	if err != nil {
		return nil, classify(err, "open connection")
	}
	eq, ok := conn.(execQuerier)
	if !ok {
		conn.Close()
		return nil, errors.New("store: driver connection lacks context methods")
	}
	if err := configure(ctx, eq, c.role); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

type execQuerier interface {
	driver.ExecerContext
	driver.QueryerContext
}

type pragmaSpec struct {
	name   string
	set    string // value to assign; "" = verify only
	want   string // expected read-back, lower case; "" = do not verify
	verify bool
}

func pragmasFor(role connRole) []pragmaSpec {
	bt := strconv.Itoa(busyTimeoutMS)
	common := []pragmaSpec{
		{name: "busy_timeout", set: bt, want: bt, verify: true},
		{name: "trusted_schema", set: "OFF", want: "0", verify: true},
		{name: "cell_size_check", set: "ON", want: "1", verify: true},
		{name: "foreign_keys", set: "ON", want: "1", verify: true},
		// Statement journals and sorter spill stay in memory: with triggers and
		// ON CONFLICT every insert needs a statement journal, and a temp file
		// for it cost one pwrite per page touched.
		{name: "temp_store", set: "MEMORY", want: "2", verify: true},
	}
	switch role {
	case roleWriter:
		return append([]pragmaSpec{
			// auto_vacuum only takes effect on a brand new file; harmless otherwise.
			{name: "auto_vacuum", set: "INCREMENTAL"},
		}, append(common,
			pragmaSpec{name: "journal_mode", set: "WAL", want: "wal", verify: true},
			pragmaSpec{name: "synchronous", set: "FULL", want: "2", verify: true},
			pragmaSpec{name: "journal_size_limit", set: strconv.Itoa(journalSizeLimit), want: strconv.Itoa(journalSizeLimit), verify: true},
			// A larger writer page cache keeps a whole batch's dirty index pages
			// in memory instead of spilling them to the WAL mid-transaction.
			pragmaSpec{name: "cache_size", set: strconv.Itoa(-writerCacheKiB), want: strconv.Itoa(-writerCacheKiB), verify: true},
			// No checkpoint inside a commit: the background checkpointer
			// (checkpoint.go) copies the WAL into the database outside the
			// writer lock, so a commit only appends to and syncs the WAL
			// (v12 G4: autocheckpoints inside size retention's and ingest's
			// commits took most of the writer's time under load).
			pragmaSpec{name: "wal_autocheckpoint", set: "0", want: "0", verify: true},
			// Deleted content is overwritten with zeros, freed pages
			// included (R12-8: free pages are kept for reuse, so deleted
			// events stayed readable in the file until reused). Measured
			// on 200,000 deleted events: delete time within run-to-run
			// noise of OFF, write-ahead log 3.6 % larger, and 12 copies
			// of a marker left (other tables) against 651,501 with OFF
			// and 409,101 with FAST (FAST leaves freed pages as they were).
			pragmaSpec{name: "secure_delete", set: "ON", want: "1", verify: true},
		)...)
	case roleCkpt:
		// Not query_only: a checkpoint writes the database file. The
		// connection runs nothing but PRAGMA wal_checkpoint.
		return append(common,
			pragmaSpec{name: "journal_mode", want: "wal", verify: true},
			pragmaSpec{name: "synchronous", set: "FULL", want: "2", verify: true},
			pragmaSpec{name: "wal_autocheckpoint", set: "0", want: "0", verify: true},
		)
	case roleReader, roleSnap:
		p := append(common,
			pragmaSpec{name: "journal_mode", want: "wal", verify: true},
			pragmaSpec{name: "synchronous", set: "FULL", want: "2", verify: true},
		)
		if role == roleReader {
			p = append(p, pragmaSpec{name: "query_only", set: "ON", want: "1", verify: true})
		}
		return p
	default: // roleCheck, roleProbe
		return append(common, pragmaSpec{name: "query_only", set: "ON", want: "1", verify: true})
	}
}

func configure(ctx context.Context, c execQuerier, role connRole) error {
	if role == 0 {
		return nil // private in-memory schema reference only
	}
	for _, p := range pragmasFor(role) {
		if p.set != "" {
			if _, err := c.ExecContext(ctx, "PRAGMA "+p.name+"="+p.set, nil); err != nil {
				return classify(err, "set pragma "+p.name)
			}
		}
		if !p.verify {
			continue
		}
		got, err := pragmaValue(ctx, c, p.name)
		if err != nil {
			return classify(err, "read pragma "+p.name)
		}
		if got != p.want {
			return fmt.Errorf("store: pragma %s did not take effect", p.name)
		}
	}
	return nil
}

func pragmaValue(ctx context.Context, c execQuerier, name string) (string, error) {
	rows, err := c.QueryContext(ctx, "PRAGMA "+name, nil)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	dest := make([]driver.Value, len(rows.Columns()))
	if err := rows.Next(dest); err != nil {
		if err == io.EOF {
			return "", errors.New("no result")
		}
		return "", err
	}
	if len(dest) == 0 {
		return "", errors.New("no column")
	}
	switch v := dest[0].(type) {
	case int64:
		return strconv.FormatInt(v, 10), nil
	case string:
		return strings.ToLower(v), nil
	case []byte:
		return strings.ToLower(string(v)), nil
	default:
		return fmt.Sprint(v), nil
	}
}

// classify maps SQLite result codes onto the store's sentinel errors. The
// driver message is kept for operators; it carries SQLite's own text (column
// and constraint names), never bound parameter values.
func classify(err error, what string) error {
	if err == nil {
		return nil
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		switch se.Code() & 0xff {
		case sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB:
			return fmt.Errorf("%w: %s: %v", ErrCorrupt, what, err)
		case sqlite3.SQLITE_FULL:
			return fmt.Errorf("%w: %s: disk or database full", ErrFull, what)
		}
	}
	return fmt.Errorf("store: %s: %w", what, err)
}
