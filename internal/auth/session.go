package auth

// Adapted from Queue Goblin internal/auth (session.go).

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"
)

// Session limits for Security Goblin.
const (
	DefaultIdle     = 8 * time.Hour
	DefaultAbsolute = 24 * time.Hour
	DefaultMax      = 256
	DefaultPerUser  = 10
	// ProtectedRole is the role whose sessions another role's sign-in never
	// evicts.
	ProtectedRole = "admin"
	maxCookieLen  = 128
)

// ErrSessionsFull means the store holds Max live sessions and none may be
// evicted for this sign-in (all belong to the protected role and the new
// session does not).
var ErrSessionsFull = errors.New("too many sessions")

// EndReason says why a session ended.
type EndReason uint8

const (
	EndLogout   EndReason = iota + 1 // Delete
	EndIdle                          // idle limit
	EndAbsolute                      // absolute limit
	EndEvicted                       // dropped to make room: the user's own oldest past PerUser, or another past Max
	EndUser                          // DeleteForUser: password, role or disabled state changed
	EndAll                           // DeleteAll
	EndStrike                        // ended by the caller after repeated wrong re-authentication
)

func (r EndReason) String() string {
	switch r {
	case EndLogout:
		return "logout"
	case EndIdle:
		return "idle"
	case EndAbsolute:
		return "absolute"
	case EndEvicted:
		return "evicted"
	case EndUser:
		return "user_changed"
	case EndAll:
		return "all"
	case EndStrike:
		return "strike"
	}
	return "unknown"
}

// Session is one signed-in browser. ID is a hex digest of the cookie token:
// it identifies the session for bookkeeping but is not a credential (the
// cookie cannot be derived from it).
type Session struct {
	ID      string
	User    string
	Role    string
	CSRF    string
	Created time.Time
	Seen    time.Time
}

// Sessions is an in-memory store keyed by SHA-256 of the cookie token. It
// prints as "auth.Sessions" for every fmt verb and in log/slog.
//
// Each user holds at most PerUser sessions: a new one evicts that user's
// own oldest. When the whole store is full, a new session evicts the user's
// own oldest first, then the oldest session of another user whose role is
// not ProtectedRole; a ProtectedRole session is evicted only for another
// ProtectedRole session. Otherwise Create refuses (ErrSessionsFull).
//
// Not guaranteed: sessions do not survive a restart; a session is not
// re-checked against the user database on every request, so callers must
// call DeleteForUser whenever a user's password, role or enabled state
// changes. Enough accounts of a non-protected role (Max/PerUser of them)
// can still sign out other users of that role, or, with every slot held,
// keep a new non-protected session from starting.
type Sessions struct {
	mu       sync.Mutex
	byDigest map[string]*Session
	Idle     time.Duration
	Absolute time.Duration
	Max      int
	PerUser  int // sessions per user; <= 0 means DefaultPerUser
	Now      func() time.Time
	// Ended, when set, is told of every session that ends, once, after the
	// lock is released. Set it before the store is used.
	Ended func(Session, EndReason)
}

// String gives "auth.Sessions".
func (s *Sessions) String() string { return "auth.Sessions" }

// GoString gives the same as String.
func (s *Sessions) GoString() string { return s.String() }

// Format gives the same as String for every verb and flag.
func (s *Sessions) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// LogValue gives the same as String in log/slog.
func (s *Sessions) LogValue() slog.Value { return slog.StringValue(s.String()) }

// NewSessions returns a store with Security Goblin's limits: 8 h idle,
// 24 h absolute, at most 256 sessions and 10 per user.
func NewSessions(now func() time.Time) *Sessions {
	if now == nil {
		now = time.Now
	}
	return &Sessions{byDigest: map[string]*Session{}, Idle: DefaultIdle, Absolute: DefaultAbsolute, Max: DefaultMax,
		PerUser: DefaultPerUser, Now: now}
}

type ended struct {
	s Session
	r EndReason
}

func digest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Create starts a session for user with role and returns the cookie token
// (never stored). Expired sessions are swept first. Past PerUser, the
// user's own oldest session is evicted; if the store is still full, see
// Sessions for which session makes room. Eviction is by creation age (ties
// by key), never arbitrary. It returns ErrSessionsFull when nothing may be
// evicted.
func (s *Sessions) Create(user, role string) (token string, sess Session, err error) {
	token = Token(32)
	k := digest(token)
	s.mu.Lock()
	gone := s.sweepLocked(nil)
	perUser := s.PerUser
	if perUser <= 0 {
		perUser = DefaultPerUser
	}
	for s.countLocked(user) >= perUser {
		gone = s.dropLocked(gone, s.oldestLocked(func(v *Session) bool { return v.User == user }), EndEvicted)
	}
	for len(s.byDigest) >= max(s.Max, 1) {
		victim := s.oldestLocked(func(v *Session) bool { return v.User == user })
		if victim == "" {
			victim = s.oldestLocked(func(v *Session) bool { return v.Role != ProtectedRole })
		}
		if victim == "" && role == ProtectedRole {
			victim = s.oldestLocked(func(*Session) bool { return true })
		}
		if victim == "" {
			s.unlockEnded(gone)
			return "", Session{}, ErrSessionsFull
		}
		gone = s.dropLocked(gone, victim, EndEvicted)
	}
	now := s.Now()
	ss := &Session{ID: k, User: user, Role: role, CSRF: Token(32), Created: now, Seen: now}
	s.byDigest[k] = ss
	out := *ss
	s.unlockEnded(gone)
	return token, out, nil
}

func (s *Sessions) countLocked(user string) int {
	n := 0
	for _, v := range s.byDigest {
		if v.User == user {
			n++
		}
	}
	return n
}

// oldestLocked returns the key of the session created longest ago among
// those match accepts (ties by key), or "".
func (s *Sessions) oldestLocked(match func(*Session) bool) string {
	var oldestKey string
	var oldest time.Time
	for key, v := range s.byDigest {
		if !match(v) {
			continue
		}
		if oldestKey == "" || v.Created.Before(oldest) || (v.Created.Equal(oldest) && key < oldestKey) {
			oldestKey, oldest = key, v.Created
		}
	}
	return oldestKey
}

// Get returns the live session for token and refreshes its idle timer.
func (s *Sessions) Get(token string) (Session, bool) {
	if token == "" || len(token) > maxCookieLen {
		return Session{}, false
	}
	k := digest(token)
	s.mu.Lock()
	ss, ok := s.byDigest[k]
	if !ok {
		s.mu.Unlock()
		return Session{}, false
	}
	now := s.Now()
	if r, dead := s.expired(ss, now); dead {
		s.unlockEnded(s.dropLocked(nil, k, r))
		return Session{}, false
	}
	ss.Seen = now
	out := *ss
	s.mu.Unlock()
	return out, true
}

func (s *Sessions) expired(ss *Session, now time.Time) (EndReason, bool) {
	switch {
	case now.Sub(ss.Created) >= s.Absolute:
		return EndAbsolute, true
	case now.Sub(ss.Seen) >= s.Idle:
		return EndIdle, true
	}
	return 0, false
}

// Delete ends the session for token (sign-out).
func (s *Sessions) Delete(token string) {
	if token == "" || len(token) > maxCookieLen {
		return
	}
	s.mu.Lock()
	s.unlockEnded(s.dropLocked(nil, digest(token), EndLogout))
}

// End ends the session with the given ID for reason (for example
// EndStrike). It reports whether one was ended.
func (s *Sessions) End(id string, reason EndReason) bool {
	s.mu.Lock()
	gone := s.dropLocked(nil, id, reason)
	s.unlockEnded(gone)
	return len(gone) > 0
}

// DeleteForUser ends every session of user and returns how many ended.
func (s *Sessions) DeleteForUser(user string) int {
	s.mu.Lock()
	var gone []ended
	for k, v := range s.byDigest {
		if v.User == user {
			gone = s.dropLocked(gone, k, EndUser)
		}
	}
	s.unlockEnded(gone)
	return len(gone)
}

// DeleteAll ends every session.
func (s *Sessions) DeleteAll() {
	s.mu.Lock()
	var gone []ended
	for k := range s.byDigest {
		gone = s.dropLocked(gone, k, EndAll)
	}
	s.unlockEnded(gone)
}

// Sweep drops sessions past a limit; a timer may call it.
func (s *Sessions) Sweep() {
	s.mu.Lock()
	s.unlockEnded(s.sweepLocked(nil))
}

// Len is the number of sessions held, live or not yet swept.
func (s *Sessions) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byDigest)
}

func (s *Sessions) sweepLocked(gone []ended) []ended {
	now := s.Now()
	for k, v := range s.byDigest {
		if r, dead := s.expired(v, now); dead {
			gone = s.dropLocked(gone, k, r)
		}
	}
	return gone
}

func (s *Sessions) dropLocked(gone []ended, k string, r EndReason) []ended {
	if v, ok := s.byDigest[k]; ok {
		delete(s.byDigest, k)
		gone = append(gone, ended{*v, r})
	}
	return gone
}

func (s *Sessions) unlockEnded(gone []ended) {
	fn := s.Ended
	s.mu.Unlock()
	if fn == nil {
		return
	}
	for _, g := range gone {
		fn(g.s, g.r)
	}
}
