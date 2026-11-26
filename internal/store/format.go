package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ---- format check before any write (v20, gate r13) ----
//
// A build refused a database written by a newer build ("unknown schema
// version"), but only after opening it read-write: the refused open still
// changed the SQLite header (change counter and version-valid-for), so the
// file's checksum and mtime changed, and the message was the generic
// integrity one. Open, BackupDir and RestoreCheck now read the format on a
// read-only connection first (probeFormat) and refuse a newer one with
// ErrNewerFormat before anything opens the file for writing. A file whose
// format cannot be known (foreign application id, versions that disagree)
// is refused there too, with ErrCorrupt, without being written.

// ErrNewerFormat: the database was written by a newer build. It is not
// ErrCorrupt: the file may be perfectly sound. The error carries a
// *NewerFormatError with the formats.
var ErrNewerFormat = errors.New("database format is newer than this build")

// NewerFormatError reports a database of a newer format than this build
// reads. errors.Is(err, ErrNewerFormat) holds for it.
type NewerFormatError struct {
	Found     int // the database's format (PRAGMA user_version)
	Supported int // the newest format this build reads
}

func (e *NewerFormatError) Error() string {
	return fmt.Sprintf("this database was written by a newer Security Goblin (format %d); this build reads up to format %d; "+
		"use the newer build or restore a backup made by this version", e.Found, e.Supported)
}

// Is makes errors.Is(err, ErrNewerFormat) hold.
func (e *NewerFormatError) Is(target error) bool { return target == ErrNewerFormat }

// FormatVersion is the newest database format this build reads and
// writes (the number of schema migrations).
func FormatVersion() int { return schemaVersion() }

// probeFormat reads the database's format on a read-only connection and
// returns nil when this build may open it: a new (empty) file, or a
// Security Goblin database whose user_version and schema_migrations agree
// on a format up to schemaVersion(). Otherwise it returns a
// *NewerFormatError or ErrCorrupt. immutable opens the file without the
// WAL and its index (no side file is created or read): only for a file no
// process writes and whose WAL is absent or empty. Otherwise the
// connection is read-only but takes part in WAL locking (it may create the
// shared-memory index; it never writes the database or the WAL).
func probeFormat(ctx context.Context, path string, immutable bool) (err error) {
	role := roleProbe
	if immutable {
		role = roleCheck
	}
	db := sql.OpenDB(newConnector(path, role))
	db.SetMaxOpenConns(1)
	defer db.Close()
	var appID, uv, objects int64
	if err := db.QueryRowContext(ctx, `SELECT a.application_id, u.user_version FROM pragma_application_id() a, pragma_user_version() u`).Scan(&appID, &uv); err != nil {
		return classify(err, "read database format")
	}
	switch {
	case appID == 0 && uv == 0:
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema`).Scan(&objects); err != nil {
			return classify(err, "read schema")
		}
		if objects == 0 {
			return nil // brand new database
		}
		return fmt.Errorf("%w: not a Security Goblin database", ErrCorrupt)
	case appID != applicationID:
		return fmt.Errorf("%w: not a Security Goblin database", ErrCorrupt)
	}
	var maxV sql.NullInt64
	merr := db.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&maxV)
	m := int64(schemaVersion())
	switch {
	case uv > m && (merr != nil || !maxV.Valid || maxV.Int64 == uv):
		// A newer build may change schema_migrations itself; user_version
		// is the format mark every build sets.
		return &NewerFormatError{Found: int(min(uv, 1<<31-1)), Supported: int(m)}
	case merr != nil:
		return fmt.Errorf("%w: schema_migrations unreadable", ErrCorrupt)
	case !maxV.Valid || maxV.Int64 != uv || uv < 1:
		return fmt.Errorf("%w: unknown schema version", ErrCorrupt)
	}
	return nil
}
