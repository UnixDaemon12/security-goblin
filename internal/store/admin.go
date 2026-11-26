package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// ---- Sources ----

const (
	maxParsers       = 16
	maxCIDRs         = 64
	maxExpectedEvery = 30 * 24 * time.Hour
)

func validSourceType(t SourceType) bool {
	switch t {
	case SourceSyslogUDP, SourceSyslogTCP, SourceSyslogTLS, SourceHTTP, SourceFile:
		return true
	}
	return false
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// validSource checks a source config. It does not check that parser names
// exist in the registry (the caller owns the registry).
func validSource(src *Source) bool {
	if !event.ValidID(src.ID) || !plainText(src.Name, 1, 128) || !validSourceType(src.Type) ||
		len(src.Parsers) > maxParsers || len(src.AllowCIDRs) > maxCIDRs ||
		src.ExpectedEvery < 0 || src.ExpectedEvery > maxExpectedEvery {
		return false
	}
	seen := map[string]bool{}
	for _, p := range src.Parsers {
		if !event.ValidID(p) || seen[p] {
			return false
		}
		seen[p] = true
	}
	for _, c := range src.AllowCIDRs {
		if len(c) > 64 {
			return false
		}
		if _, err := netip.ParsePrefix(c); err != nil {
			if _, err := netip.ParseAddr(c); err != nil {
				return false
			}
		}
	}
	if src.ClientCertSHA256 != "" && (len(src.ClientCertSHA256) != 64 || !isLowerHex(src.ClientCertSHA256) || src.Type != SourceSyslogTLS) {
		return false
	}
	if src.FilePath != "" {
		if src.Type != SourceFile || len(src.FilePath) > 4096 || !filepath.IsAbs(src.FilePath) ||
			filepath.Clean(src.FilePath) != src.FilePath || !plainText(src.FilePath, 1, 4096) {
			return false
		}
	} else if src.Type == SourceFile {
		return false
	}
	if len(src.TokenHash) != 0 && (len(src.TokenHash) != 32 || src.Type != SourceHTTP) {
		return false
	}
	return true
}

func jsonStrings(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v) // []string never fails
	return string(b)
}

func parseStrings(s string, max int) ([]string, error) {
	var v []string
	if err := json.Unmarshal([]byte(s), &v); err != nil || len(v) > max {
		return nil, fmt.Errorf("%w: stored list unreadable", ErrCorrupt)
	}
	if len(v) == 0 {
		return nil, nil
	}
	return v, nil
}

const sourceCols = `id, name, type, parsers, allow_cidrs, client_cert_sha256, file_path, token_hash, expected_every, enabled, created, updated`

func scanSource(sc scanner) (Source, error) {
	var (
		src                 Source
		typ, parsers, cidrs string
		every, enabled      int64
		created, updated    int64
	)
	if err := sc.Scan(&src.ID, &src.Name, &typ, &parsers, &cidrs, &src.ClientCertSHA256, &src.FilePath, &src.TokenHash,
		&every, &enabled, &created, &updated); err != nil {
		return src, err
	}
	src.Type, src.ExpectedEvery, src.Enabled = SourceType(typ), time.Duration(every), enabled == 1
	src.Created, src.Updated = fromNanos(created), fromNanos(updated)
	var err error
	if src.Parsers, err = parseStrings(parsers, maxParsers); err != nil {
		return src, err
	}
	if src.AllowCIDRs, err = parseStrings(cidrs, maxCIDRs); err != nil {
		return src, err
	}
	if len(src.TokenHash) == 0 {
		src.TokenHash = nil
	}
	return src, nil
}

// ListSources returns all sources ordered by id (at most MaxSources).
func (s *SQLite) ListSources(ctx context.Context) ([]Source, error) {
	var out []Source
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+sourceCols+` FROM sources ORDER BY id LIMIT ?`, MaxSources)
		if err != nil {
			return classify(err, "list sources")
		}
		defer rows.Close()
		for rows.Next() {
			src, err := scanSource(rows)
			if err != nil {
				return classify(err, "list sources")
			}
			out = append(out, src)
		}
		return classify(rows.Err(), "list sources")
	})
	return out, err
}

// GetSource returns one source or ErrNotFound.
func (s *SQLite) GetSource(ctx context.Context, id string) (Source, error) {
	if !event.ValidID(id) {
		return Source{}, ErrNotFound
	}
	var src Source
	err := s.read(ctx, func(tx *sql.Tx) error {
		var err error
		src, err = scanSource(tx.QueryRowContext(ctx, `SELECT `+sourceCols+` FROM sources WHERE id=?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return classify(err, "get source")
	})
	return src, err
}

// PutSource creates or updates a source. Created is kept on update; Created
// and Updated are set by the store. At most MaxSources may exist.
func (s *SQLite) PutSource(ctx context.Context, src Source) error {
	if !validSource(&src) {
		return fmt.Errorf("%w: source", ErrInvalid)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		now := s.now().UnixNano()
		var exists int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM sources WHERE id=?`, src.ID).Scan(&exists)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return classify(err, "put source")
		}
		var token any
		if len(src.TokenHash) == 32 {
			token = src.TokenHash
		}
		enabled := 0
		if src.Enabled {
			enabled = 1
		}
		if exists == 1 {
			_, err = tx.ExecContext(ctx, `UPDATE sources SET name=?, type=?, parsers=?, allow_cidrs=?, client_cert_sha256=?, file_path=?,
 token_hash=?, expected_every=?, enabled=?, updated=? WHERE id=?`, src.Name, string(src.Type), jsonStrings(src.Parsers),
				jsonStrings(src.AllowCIDRs), src.ClientCertSHA256, src.FilePath, token, int64(src.ExpectedEvery), enabled, now, src.ID)
			return classify(err, "update source")
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sources`).Scan(&n); err != nil {
			return classify(err, "count sources")
		}
		if n >= MaxSources {
			return fmt.Errorf("%w: too many sources", ErrConflict)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO sources(`+sourceCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, src.ID, src.Name, string(src.Type),
			jsonStrings(src.Parsers), jsonStrings(src.AllowCIDRs), src.ClientCertSHA256, src.FilePath, token,
			int64(src.ExpectedEvery), enabled, now, now)
		return classify(err, "insert source")
	})
}

// DeleteSource removes a source config. Its stored events and durable
// counters are kept (evidence is never removed by a config change).
func (s *SQLite) DeleteSource(ctx context.Context, id string) error {
	if !event.ValidID(id) {
		return ErrNotFound
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, `DELETE FROM sources WHERE id=?`, id)
		if err != nil {
			return classify(err, "delete source")
		}
		if n, err := r.RowsAffected(); err != nil {
			return classify(err, "delete source")
		} else if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// SourceStats returns durable counters for every configured source and every
// source id that has counters (including "" for unattributed refusals).
// Events24h counts stored events received in the last 24 hours (exact):
// it sums the per-minute rollup and counts the partial first minute from
// the receipt-time index, so its cost is bounded by sources x 1440 rollup
// rows plus one minute of events, not by the events in the window.
func (s *SQLite) SourceStats(ctx context.Context) ([]SourceStats, error) {
	var out []SourceStats
	since := s.now().Add(-24 * time.Hour).UnixNano()
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM sources UNION SELECT source FROM source_counters ORDER BY 1 LIMIT ?`, MaxSources+MaxBatchCounters)
		if err != nil {
			return classify(err, "source stats")
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return classify(err, "source stats")
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return classify(err, "source stats")
		}
		recent, err := eventsSince(ctx, tx, ids, since)
		if err != nil {
			return err
		}
		for _, id := range ids {
			st := SourceStats{Source: id}
			var c [7]int64
			var last int64
			err := tx.QueryRowContext(ctx, `SELECT parsed, ignored, unsupported, malformed, oversize, dropped, refused, last_receipt
 FROM source_counters WHERE source=?`, id).Scan(&c[0], &c[1], &c[2], &c[3], &c[4], &c[5], &c[6], &last)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return classify(err, "source stats")
			}
			st.Totals = SourceCounter{Source: id, Parsed: uint64(c[0]), Ignored: uint64(c[1]), Unsupported: uint64(c[2]),
				Malformed: uint64(c[3]), Oversize: uint64(c[4]), Dropped: uint64(c[5]), Refused: uint64(c[6]), LastReceipt: fromNanos(last)}
			st.LastReceipt = st.Totals.LastReceipt
			st.Events24h = uint64(recent[id])
			out = append(out, st)
		}
		return nil
	})
	return out, err
}

// ---- Users ----

func validUserName(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validUser(u *User) bool {
	return validUserName(u.Name) && (u.Role == RoleAdmin || u.Role == RoleViewer) && plainText(u.PassHash, 1, 512)
}

const userCols = `id, name, role, pass_hash, disabled, created, password_set`

func scanUser(sc scanner) (User, error) {
	var u User
	var role string
	var disabled, created, pset int64
	if err := sc.Scan(&u.ID, &u.Name, &role, &u.PassHash, &disabled, &created, &pset); err != nil {
		return u, err
	}
	u.Role, u.Disabled, u.Created, u.PasswordSet = Role(role), disabled == 1, fromNanos(created), fromNanos(pset)
	return u, nil
}

// ListUsers returns all users ordered by name.
func (s *SQLite) ListUsers(ctx context.Context) ([]User, error) {
	var out []User
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY name LIMIT ?`, MaxUsers)
		if err != nil {
			return classify(err, "list users")
		}
		defer rows.Close()
		for rows.Next() {
			u, err := scanUser(rows)
			if err != nil {
				return classify(err, "list users")
			}
			out = append(out, u)
		}
		return classify(rows.Err(), "list users")
	})
	return out, err
}

// GetUser returns a user by name or ErrNotFound.
func (s *SQLite) GetUser(ctx context.Context, name string) (User, error) {
	if !validUserName(name) {
		return User{}, ErrNotFound
	}
	var u User
	err := s.read(ctx, func(tx *sql.Tx) error {
		var err error
		u, err = scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE name=?`, name))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return classify(err, "get user")
	})
	return u, err
}

// CreateUser adds a user. ErrConflict if the name exists or MaxUsers is
// reached. Created and PasswordSet are set by the store.
func (s *SQLite) CreateUser(ctx context.Context, u User) (User, error) {
	if !validUser(&u) {
		return User{}, fmt.Errorf("%w: user", ErrInvalid)
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		var n, dup int
		if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(name=?),0) FROM users`, u.Name).Scan(&n, &dup); err != nil {
			return classify(err, "create user")
		}
		if dup > 0 || n >= MaxUsers {
			return ErrConflict
		}
		now := s.now()
		r, err := tx.ExecContext(ctx, `INSERT INTO users(name, role, pass_hash, disabled, created, password_set) VALUES(?,?,?,?,?,?)`,
			u.Name, string(u.Role), u.PassHash, boolInt(u.Disabled), now.UnixNano(), now.UnixNano())
		if err != nil {
			return classify(err, "create user")
		}
		if u.ID, err = r.LastInsertId(); err != nil {
			return classify(err, "create user")
		}
		u.Created, u.PasswordSet = fromNanos(now.UnixNano()), fromNanos(now.UnixNano())
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

// CreateFirstAdmin creates the first user, an enabled admin, only when the
// store holds no user at all; the count and the insert are one write
// transaction, so concurrent callers create exactly one admin and the rest
// get ErrConflict. u must have RoleAdmin and Disabled false (ErrInvalid).
func (s *SQLite) CreateFirstAdmin(ctx context.Context, u User) (User, error) {
	if !validUser(&u) || u.Role != RoleAdmin || u.Disabled {
		return User{}, fmt.Errorf("%w: first admin", ErrInvalid)
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
			return classify(err, "create first admin")
		}
		if n != 0 {
			return fmt.Errorf("%w: users already exist", ErrConflict)
		}
		now := s.now()
		r, err := tx.ExecContext(ctx, `INSERT INTO users(name, role, pass_hash, disabled, created, password_set) VALUES(?,?,?,0,?,?)`,
			u.Name, string(RoleAdmin), u.PassHash, now.UnixNano(), now.UnixNano())
		if err != nil {
			return classify(err, "create first admin")
		}
		if u.ID, err = r.LastInsertId(); err != nil {
			return classify(err, "create first admin")
		}
		u.Created, u.PasswordSet = fromNanos(now.UnixNano()), fromNanos(now.UnixNano())
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// otherEnabledAdmins counts enabled admins other than id.
func otherEnabledAdmins(ctx context.Context, tx *sql.Tx, id int64) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role='admin' AND disabled=0 AND id<>?`, id).Scan(&n)
	return n, classify(err, "count admins")
}

// UpdateUser updates the user with u.ID (name, role, password hash,
// disabled). PasswordSet is updated when the hash changes. Demoting or
// disabling the last enabled admin is refused with ErrConflict, as is a
// rename onto an existing name.
func (s *SQLite) UpdateUser(ctx context.Context, u User) error {
	if u.ID <= 0 || !validUser(&u) {
		return fmt.Errorf("%w: user", ErrInvalid)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		cur, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, u.ID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return classify(err, "update user")
		}
		wasAdmin := cur.Role == RoleAdmin && !cur.Disabled
		isAdmin := u.Role == RoleAdmin && !u.Disabled
		if wasAdmin && !isAdmin {
			n, err := otherEnabledAdmins(ctx, tx, u.ID)
			if err != nil {
				return err
			}
			if n == 0 {
				return fmt.Errorf("%w: last enabled admin", ErrConflict)
			}
		}
		if u.Name != cur.Name {
			var dup int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE name=?`, u.Name).Scan(&dup); err != nil {
				return classify(err, "update user")
			}
			if dup > 0 {
				return ErrConflict
			}
		}
		pset := optTime(cur.PasswordSet)
		if u.PassHash != cur.PassHash {
			pset = s.now().UnixNano()
		}
		_, err = tx.ExecContext(ctx, `UPDATE users SET name=?, role=?, pass_hash=?, disabled=?, password_set=? WHERE id=?`,
			u.Name, string(u.Role), u.PassHash, boolInt(u.Disabled), pset, u.ID)
		return classify(err, "update user")
	})
}

// DeleteUser removes a user by name; the last enabled admin cannot be deleted
// (ErrConflict).
func (s *SQLite) DeleteUser(ctx context.Context, name string) error {
	if !validUserName(name) {
		return ErrNotFound
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		cur, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE name=?`, name))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return classify(err, "delete user")
		}
		if cur.Role == RoleAdmin && !cur.Disabled {
			n, err := otherEnabledAdmins(ctx, tx, cur.ID)
			if err != nil {
				return err
			}
			if n == 0 {
				return fmt.Errorf("%w: last enabled admin", ErrConflict)
			}
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM users WHERE id=?`, cur.ID)
		return classify(err, "delete user")
	})
}

// UserCount returns the number of users (0 means first-run setup).
func (s *SQLite) UserCount(ctx context.Context) (int, error) {
	var n int
	err := s.read(ctx, func(tx *sql.Tx) error {
		return classify(tx.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n), "count users")
	})
	return n, err
}

// ---- API tokens ----

func validScope(sc Scope) bool {
	return sc == ScopeReadIncidents || sc == ScopeReadCoverage || sc == ScopeReadEvents
}

const tokenCols = `id, name, hash, scopes, created, last_used, expires, revoked`

func scanToken(sc scanner) (APIToken, error) {
	var t APIToken
	var scopes string
	var created, last, exp, revoked int64
	if err := sc.Scan(&t.ID, &t.Name, &t.Hash, &scopes, &created, &last, &exp, &revoked); err != nil {
		return t, err
	}
	ss, err := parseStrings(scopes, 8)
	if err != nil {
		return t, err
	}
	for _, x := range ss {
		t.Scopes = append(t.Scopes, Scope(x))
	}
	t.Created, t.LastUsed, t.Expires, t.Revoked = fromNanos(created), fromNanos(last), fromNanos(exp), revoked == 1
	return t, nil
}

// ListTokens returns all tokens (hashes included; never plaintext) by id.
func (s *SQLite) ListTokens(ctx context.Context) ([]APIToken, error) {
	var out []APIToken
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+tokenCols+` FROM api_tokens ORDER BY id LIMIT ?`, MaxTokens)
		if err != nil {
			return classify(err, "list tokens")
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanToken(rows)
			if err != nil {
				return classify(err, "list tokens")
			}
			out = append(out, t)
		}
		return classify(rows.Err(), "list tokens")
	})
	return out, err
}

// CreateToken stores a token by its SHA-256 hash. Scopes must be non-empty,
// known and unique. Created is set by the store; LastUsed and Revoked start
// clear. ErrConflict if the hash already exists or MaxTokens is reached.
func (s *SQLite) CreateToken(ctx context.Context, t APIToken) (APIToken, error) {
	if !plainText(t.Name, 1, 64) || len(t.Hash) != 32 || len(t.Scopes) == 0 || len(t.Scopes) > 3 ||
		(!t.Expires.IsZero() && !trustedOK(t.Expires)) {
		return APIToken{}, fmt.Errorf("%w: token", ErrInvalid)
	}
	seen := map[Scope]bool{}
	var scopes []string
	for _, sc := range t.Scopes {
		if !validScope(sc) || seen[sc] {
			return APIToken{}, fmt.Errorf("%w: token scope", ErrInvalid)
		}
		seen[sc] = true
		scopes = append(scopes, string(sc))
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		var n, dup int
		if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(hash=?),0) FROM api_tokens`, t.Hash).Scan(&n, &dup); err != nil {
			return classify(err, "create token")
		}
		if dup > 0 || n >= MaxTokens {
			return ErrConflict
		}
		now := s.now().UnixNano()
		r, err := tx.ExecContext(ctx, `INSERT INTO api_tokens(name, hash, scopes, created, last_used, expires, revoked) VALUES(?,?,?,?,0,?,0)`,
			t.Name, t.Hash, jsonStrings(scopes), now, optTime(t.Expires))
		if err != nil {
			return classify(err, "create token")
		}
		if t.ID, err = r.LastInsertId(); err != nil {
			return classify(err, "create token")
		}
		t.Created, t.LastUsed, t.Revoked = fromNanos(now), time.Time{}, false
		return nil
	})
	if err != nil {
		return APIToken{}, err
	}
	return t, nil
}

// TokenByHash looks a token up by SHA-256 hash. Revoked tokens and tokens
// whose Expires is at or before the store clock are reported as ErrNotFound,
// so callers cannot accidentally accept them. Callers must still check
// scopes.
func (s *SQLite) TokenByHash(ctx context.Context, hash []byte) (APIToken, error) {
	if len(hash) != 32 {
		return APIToken{}, ErrNotFound
	}
	var t APIToken
	err := s.read(ctx, func(tx *sql.Tx) error {
		var err error
		t, err = scanToken(tx.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE hash=?`, hash))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return classify(err, "token")
	})
	if err != nil {
		return APIToken{}, err
	}
	if t.Revoked || (!t.Expires.IsZero() && !t.Expires.After(s.now())) {
		return APIToken{}, ErrNotFound
	}
	return t, nil
}

// RevokeToken marks a token revoked (it is kept for the audit trail).
func (s *SQLite) RevokeToken(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked=1 WHERE id=?`, id)
		if err != nil {
			return classify(err, "revoke token")
		}
		if n, err := r.RowsAffected(); err != nil {
			return classify(err, "revoke token")
		} else if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// TouchToken records last use; it never moves LastUsed backwards.
func (s *SQLite) TouchToken(ctx context.Context, id int64, at time.Time) error {
	if !trustedOK(at) {
		return fmt.Errorf("%w: time", ErrInvalid)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, `UPDATE api_tokens SET last_used=max(last_used, ?) WHERE id=?`, at.UnixNano(), id)
		if err != nil {
			return classify(err, "touch token")
		}
		if n, err := r.RowsAffected(); err != nil {
			return classify(err, "touch token")
		} else if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ---- Audit ----

func validAction(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Audit appends an entry. The table refuses UPDATE and DELETE by trigger;
// retention never removes audit rows. A zero At uses the store clock.
func (s *SQLite) Audit(ctx context.Context, e AuditEntry) error {
	e, err := s.checkAudit(e)
	if err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx) error { return insertAudit(ctx, tx, e) })
}

// checkAudit fills a zero At with the store clock and validates e.
func (s *SQLite) checkAudit(e AuditEntry) (AuditEntry, error) {
	if e.At.IsZero() {
		e.At = s.now()
	}
	if !trustedOK(e.At) || !plainText(e.Actor, 1, maxActor) || !plainText(e.Addr, 0, 64) || !validAction(e.Action) ||
		!plainText(e.Target, 0, 256) || !plainText(e.Detail, 0, 256) {
		return e, fmt.Errorf("%w: audit entry", ErrInvalid)
	}
	return e, nil
}

// insertAudit appends a checked audit row in tx.
func insertAudit(ctx context.Context, tx *sql.Tx, e AuditEntry) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO audit(at, actor, addr, action, target, detail) VALUES(?,?,?,?,?,?)`,
		e.At.UnixNano(), e.Actor, e.Addr, e.Action, e.Target, e.Detail)
	return classify(err, "audit")
}

// setSettingAudited stores the reserved setting key=value and the audit row
// e in one write transaction: both commit or neither does, so a
// retention-relevant setting never changes without its audit row (v10:
// the web forms saved first and audited after, best effort). An invalid e
// is refused (ErrInvalid) before anything is written. onCommit runs after
// the commit only (in-memory copies of the setting).
func (s *SQLite) setSettingAudited(ctx context.Context, key, value, what string, e AuditEntry, onCommit func()) error {
	e, err := s.checkAudit(e)
	if err != nil {
		return err
	}
	return s.writeThen(ctx, func(tx *sql.Tx) error {
		if err := insertAudit(ctx, tx, e); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`, key, value, s.now().UnixNano())
		return classify(err, what)
	}, onCommit)
}

// ListAudit returns entries newest first with keyset pagination on Before.
// Limit 0 means 100; 1..MaxAuditPage is accepted.
func (s *SQLite) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	limit, err := clampLimit(f.Limit, 100, MaxAuditPage)
	if err != nil {
		return nil, err
	}
	if f.Before < 0 || (f.Action != "" && !validAction(f.Action)) {
		return nil, fmt.Errorf("%w: audit filter", ErrInvalid)
	}
	var where []string
	var args []any
	if f.Action != "" {
		where = append(where, "action=?")
		args = append(args, f.Action)
	}
	if f.Before > 0 {
		where = append(where, "id<?")
		args = append(args, f.Before)
	}
	q := `SELECT id, at, actor, addr, action, target, detail FROM audit`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	var out []AuditEntry
	err = s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return classify(err, "list audit")
		}
		defer rows.Close()
		for rows.Next() {
			var e AuditEntry
			var at int64
			if err := rows.Scan(&e.ID, &at, &e.Actor, &e.Addr, &e.Action, &e.Target, &e.Detail); err != nil {
				return classify(err, "list audit")
			}
			e.At = fromNanos(at)
			out = append(out, e)
		}
		return classify(rows.Err(), "list audit")
	})
	return out, err
}

// ---- Settings ----

// GetSetting returns a setting value. Keys are 1..64 of [a-z0-9._-].
func (s *SQLite) GetSetting(ctx context.Context, key string) (string, bool, error) {
	if !validAction(key) {
		return "", false, fmt.Errorf("%w: setting key", ErrInvalid)
	}
	var v string
	found := false
	err := s.read(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return classify(err, "get setting")
		}
		found = true
		return nil
	})
	return v, found, err
}

// PutSetting stores a setting (value: valid UTF-8, no control characters,
// at most 4096 bytes). Secrets must never be stored here. Keys starting
// with "store." are owned by the store (size policy, clean-shutdown
// marker) and refused with ErrInvalid; use SetSizePolicyAudited.
func (s *SQLite) PutSetting(ctx context.Context, key, value string) error {
	if !validAction(key) || !plainText(value, 0, maxSetting) || strings.HasPrefix(key, reservedSettingPrefix) {
		return fmt.Errorf("%w: setting", ErrInvalid)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`, key, value, s.now().UnixNano())
		return classify(err, "put setting")
	})
}

// SettingKV is one setting for PutSettings.
type SettingKV struct{ Key, Value string }

// MaxPutSettings bounds one PutSettings call (entries).
const MaxPutSettings = 4096

// PutSettings stores several settings in one transaction: all or none,
// with one commit (one fsync) instead of one per setting. Every entry is
// validated like PutSetting first; any invalid entry (or more than
// MaxPutSettings entries) refuses the whole call with ErrInvalid before
// anything is written. A key given twice keeps the later value.
func (s *SQLite) PutSettings(ctx context.Context, kvs []SettingKV) error {
	if len(kvs) == 0 || len(kvs) > MaxPutSettings {
		return fmt.Errorf("%w: settings", ErrInvalid)
	}
	for _, kv := range kvs {
		if !validAction(kv.Key) || !plainText(kv.Value, 0, maxSetting) || strings.HasPrefix(kv.Key, reservedSettingPrefix) {
			return fmt.Errorf("%w: setting", ErrInvalid)
		}
	}
	now := s.now().UnixNano()
	return s.write(ctx, func(tx *sql.Tx) error {
		st, err := tx.PrepareContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`)
		if err != nil {
			return classify(err, "put settings")
		}
		defer st.Close()
		for _, kv := range kvs {
			if _, err := st.ExecContext(ctx, kv.Key, kv.Value, now); err != nil {
				return classify(err, "put settings")
			}
		}
		return nil
	})
}

// Retention policy bounds.
const (
	MinMaxBytes = 16 << 20
	MaxMaxBytes = 1 << 40
)

func validRetention(r Retention) bool {
	return r.EventDays >= 1 && r.EventDays <= 3650 && r.ResolvedDays >= 1 && r.ResolvedDays <= 3650 &&
		r.MaxBytes >= MinMaxBytes && r.MaxBytes <= MaxMaxBytes
}

func loadRetention(ctx context.Context, db *sql.DB) (Retention, error) {
	var r Retention
	err := db.QueryRowContext(ctx, `SELECT event_days, resolved_days, max_bytes FROM retention_policy WHERE id=1`).Scan(&r.EventDays, &r.ResolvedDays, &r.MaxBytes)
	if err != nil {
		return r, fmt.Errorf("%w: retention policy unreadable", ErrCorrupt)
	}
	if r.EventDays < 1 || r.ResolvedDays < 1 || r.MaxBytes < 0 {
		return r, fmt.Errorf("%w: retention policy out of range", ErrCorrupt)
	}
	return r, nil
}

// Retention returns the current policy.
func (s *SQLite) Retention(ctx context.Context) (Retention, error) {
	if s.closed.Load() {
		return Retention{}, ErrClosed
	}
	return *s.ret.Load(), nil
}

// SetRetention replaces the policy. EventDays and ResolvedDays are 1..3650;
// MaxBytes is MinMaxBytes..MaxMaxBytes (there is no unlimited setting).
func (s *SQLite) SetRetention(ctx context.Context, r Retention) error {
	if !validRetention(r) {
		return fmt.Errorf("%w: retention", ErrInvalid)
	}
	err := s.writeThen(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE retention_policy SET event_days=?, resolved_days=?, max_bytes=? WHERE id=1`,
			r.EventDays, r.ResolvedDays, r.MaxBytes)
		return classify(err, "set retention")
	}, func() { s.ret.Store(&r) })
	if errors.Is(err, ErrUncertain) {
		s.resyncRetention(r)
	}
	return err
}

// AuditedSetting is one plain setting (PutSetting's rules: not reserved)
// that SetRetentionAudited saves with its own audit row.
type AuditedSetting struct {
	Key, Value string
	Audit      AuditEntry
}

// SetRetentionAudited replaces the policy (SetRetention's bounds) and saves
// each of more, with e and each setting's audit row, in one write
// transaction: all of it commits or none does, so the retention days, the
// size cap and a setting such as raw-line retention never change without
// their audit rows (R12-5: they were saved first and audited after, best
// effort). Any invalid part refuses the whole call with ErrInvalid before
// anything is written. A commit with an unknown outcome returns
// ErrUncertain (the cached policy is re-read, as SetRetention does).
func (s *SQLite) SetRetentionAudited(ctx context.Context, r Retention, e AuditEntry, more ...AuditedSetting) error {
	if !validRetention(r) || len(more) > 8 {
		return fmt.Errorf("%w: retention", ErrInvalid)
	}
	e, err := s.checkAudit(e)
	if err != nil {
		return err
	}
	for i := range more {
		m := &more[i]
		if !validAction(m.Key) || !plainText(m.Value, 0, maxSetting) || strings.HasPrefix(m.Key, reservedSettingPrefix) {
			return fmt.Errorf("%w: setting", ErrInvalid)
		}
		if m.Audit, err = s.checkAudit(m.Audit); err != nil {
			return err
		}
	}
	now := s.now().UnixNano()
	err = s.writeThen(ctx, func(tx *sql.Tx) error {
		if err := insertAudit(ctx, tx, e); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE retention_policy SET event_days=?, resolved_days=?, max_bytes=? WHERE id=1`,
			r.EventDays, r.ResolvedDays, r.MaxBytes); err != nil {
			return classify(err, "set retention")
		}
		for _, m := range more {
			if err := insertAudit(ctx, tx, m.Audit); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`, m.Key, m.Value, now); err != nil {
				return classify(err, "put setting")
			}
		}
		return nil
	}, func() { s.ret.Store(&r) })
	if errors.Is(err, ErrUncertain) {
		s.resyncRetention(r)
	}
	return err
}

// PutSettingAudited saves one plain setting (PutSetting's rules: not
// reserved) and its audit row in one write transaction: both commit or
// neither does, so a setting such as raw-line retention never changes
// without its row. An invalid setting or row is refused with ErrInvalid
// before anything is written; a commit with an unknown outcome returns
// ErrUncertain.
func (s *SQLite) PutSettingAudited(ctx context.Context, m AuditedSetting) error {
	if !validAction(m.Key) || !plainText(m.Value, 0, maxSetting) || strings.HasPrefix(m.Key, reservedSettingPrefix) {
		return fmt.Errorf("%w: setting", ErrInvalid)
	}
	a, err := s.checkAudit(m.Audit)
	if err != nil {
		return err
	}
	now := s.now().UnixNano()
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := insertAudit(ctx, tx, a); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated) VALUES(?,?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated`, m.Key, m.Value, now)
		return classify(err, "put setting")
	})
}

// resyncRetention refreshes the cached policy after a commit whose outcome
// is unknown, so ApplyBatch enforces what the database actually holds. It
// runs under the writer lock, so no other write can change the policy
// meanwhile. If the policy cannot be read back, the cache keeps the
// stricter (smaller) quota of the old and the attempted policy: ingest may
// be refused early, but never allowed past a quota the admin lowered.
func (s *SQLite) resyncRetention(attempted Retention) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if cur, err := loadRetention(ctx, s.r); err == nil {
		s.ret.Store(&cur)
		return
	}
	old := *s.ret.Load()
	if attempted.MaxBytes < old.MaxBytes {
		old.MaxBytes = attempted.MaxBytes
	}
	s.ret.Store(&old)
}
