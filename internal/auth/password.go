// Package auth holds Security Goblin's sign-in pieces: password hashing and
// strength rules, in-memory browser sessions with CSRF tokens, and sign-in
// and request limiters. Standard library only.
//
// Adapted from Queue Goblin internal/auth (AGPL-3.0-or-later, same author).
//
// Choices (documented defaults):
//   - PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte salt, 32-byte key
//     (OWASP's figure for PBKDF2-SHA256);
//   - session and CSRF tokens are 32 random bytes; only a SHA-256 of the
//     session token is kept in memory, so a memory dump of the session table
//     cannot be replayed as a cookie;
//   - sessions live in memory: a restart signs everyone out.
//
// What is NOT guaranteed:
//   - PBKDF2 slows offline guessing of a stolen hash; it does not make a weak
//     password safe, and it is not memory-hard;
//   - the strength check is a floor (length, a small deny list, not the user
//     name), not a measure of entropy;
//   - nothing here survives a restart, and nothing here is shared between two
//     processes.
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Iterations is the PBKDF2 work factor for new hashes.
const Iterations = 600_000

// Bounds on stored hashes: no downgrade below minIterations and bounded work
// above maxIterations, whatever a damaged database row says.
const (
	minIterations = 100_000
	maxIterations = 10_000_000
)

// MinPasswordLen is the shortest accepted password, in characters.
const MinPasswordLen = 12

// MaxPasswordLen bounds hashing work for a single attempt, in bytes.
const MaxPasswordLen = 1024

const hashAlg = "pbkdf2-sha256"

// Errors from CheckStrength. They never contain the password.
var (
	ErrWeakLength  = errors.New("the password must be 12 to 1024 characters")
	ErrWeakText    = errors.New("the password holds characters that cannot be typed")
	ErrWeakRepeat  = errors.New("the password repeats too few different characters")
	ErrWeakName    = errors.New("the password must not contain the user name")
	ErrWeakCommon  = errors.New("the password is on a list of commonly used passwords")
	ErrBadHash     = errors.New("the stored password hash is not usable")
	errHashRandom  = errors.New("cannot read random bytes for the salt")
	errHashDerive  = errors.New("cannot derive the password key")
	commonPassword = map[string]bool{}
)

func init() {
	for _, p := range []string{
		"password1234", "password12345", "password123456", "passwordpassword",
		"123456789012", "1234567890123", "12345678901234", "qwertyuiopas",
		"qwerty123456", "letmeinletmein", "administrator", "administrator1",
		"changemechangeme", "iloveyou1234", "welcome12345", "securitygoblin",
		"correcthorsebatterystaple", "abcdefghijkl", "aaaaaaaaaaaa", "trustno1trustno1",
	} {
		commonPassword[p] = true
	}
}

// CheckStrength enforces a floor: 12..1024 characters of valid UTF-8 with no
// control characters, at least 5 different characters, not containing the
// user name (case-insensitive, names of 3+ characters), and not on a short
// deny list. Long passphrases beat composition rules, so there are none.
func CheckStrength(pw, user string) error {
	if utf8.RuneCountInString(pw) < MinPasswordLen || len(pw) > MaxPasswordLen {
		return ErrWeakLength
	}
	if !utf8.ValidString(pw) {
		return ErrWeakText
	}
	distinct := map[rune]bool{}
	for _, r := range pw {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return ErrWeakText
		}
		if len(distinct) < 5 {
			distinct[unicode.ToLower(r)] = true
		}
	}
	if len(distinct) < 5 {
		return ErrWeakRepeat
	}
	lower := strings.ToLower(pw)
	if u := strings.ToLower(user); len(u) >= 3 && strings.Contains(lower, u) {
		return ErrWeakName
	}
	if commonPassword[lower] {
		return ErrWeakCommon
	}
	return nil
}

// HashPassword checks pw with CheckStrength and returns the encoded hash
// "pbkdf2-sha256$<iterations>$<salt b64>$<key b64>" (raw standard base64).
func HashPassword(pw, user string) (string, error) {
	if err := CheckStrength(pw, user); err != nil {
		return "", err
	}
	return hashWith(pw, Iterations)
}

func hashWith(pw string, iter int) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", errHashRandom
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	if err != nil {
		return "", errHashDerive
	}
	return hashAlg + "$" + strconv.Itoa(iter) + "$" + base64.RawStdEncoding.EncodeToString(salt) +
		"$" + base64.RawStdEncoding.EncodeToString(key), nil
}

// parseHash decodes an encoded hash. Only this algorithm, a bounded
// iteration count, a salt of 16..64 bytes and a 32-byte key are accepted.
func parseHash(enc string) (iter int, salt, key []byte, err error) {
	if len(enc) > 256 {
		return 0, nil, nil, ErrBadHash
	}
	parts := strings.Split(enc, "$")
	if len(parts) != 4 || parts[0] != hashAlg {
		return 0, nil, nil, ErrBadHash
	}
	if parts[1] == "" || strings.Trim(parts[1], "0123456789") != "" || parts[1][0] == '0' {
		return 0, nil, nil, ErrBadHash
	}
	iter, err = strconv.Atoi(parts[1])
	if err != nil || iter < minIterations || iter > maxIterations {
		return 0, nil, nil, ErrBadHash
	}
	salt, err1 := base64.RawStdEncoding.Strict().DecodeString(parts[2])
	key, err2 := base64.RawStdEncoding.Strict().DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(salt) < 16 || len(salt) > 64 || len(key) != 32 {
		return 0, nil, nil, ErrBadHash
	}
	return iter, salt, key, nil
}

// ValidHash reports whether enc is a hash Verify can check.
func ValidHash(enc string) bool {
	_, _, _, err := parseHash(enc)
	return err == nil
}

// VerifyPassword reports whether pw matches the encoded hash. The key
// comparison is constant-time. An unusable hash or an over-long password
// never matches.
func VerifyPassword(enc, pw string) bool {
	iter, salt, want, err := parseHash(enc)
	if err != nil || len(pw) > MaxPasswordLen {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// dummyHash is a fixed hash of a random password, made once, so a sign-in
// for a user that does not exist costs the same work as one that does.
var dummyHash = func() string {
	h, err := hashWith(Token(24), Iterations)
	if err != nil {
		panic("auth: cannot prepare the dummy hash")
	}
	return h
}()

// DummyVerify does the work of one VerifyPassword and always reports false.
// Call it when the user is unknown or disabled, so timing does not tell.
func DummyVerify(pw string) bool {
	_ = VerifyPassword(dummyHash, pw)
	return false
}

// Token returns n random bytes, URL-safe base64 encoded without padding.
func Token(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("auth: crypto/rand failed") // no safe way to continue
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Equal compares two secrets in constant time (length leaks).
func Equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
