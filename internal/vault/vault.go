// Package vault keeps Security Goblin's secrets (the webhook URL, which
// often carries a token in its path, the webhook signing secret and suite
// pairing keys) sealed with a master key that lives outside the
// data directory. Standard library only.
//
// Adapted from Queue Goblin internal/vault (vault.go), AGPL-3.0-or-later,
// same author.
//
// What is protected:
//   - the whole map of secrets is one AES-256-GCM blob (key from HKDF-SHA256
//     over the master key), bound by its additional data to the label
//     "security-goblin vault v1", the format version and the key ID, so no
//     name or value is readable on disk and any change is detected;
//   - only allow-listed names can be stored (Allowed): "notify.url",
//     "webhook.secret" and names under "pairing.";
//   - a damaged file, or one sealed with another key, is never overwritten;
//   - the master key never prints, and errors never hold key material or a
//     secret's value.
//
// What is NOT protected:
//   - anyone who can read both the master key file and the vault file, or the
//     process memory, can read every secret;
//   - an older vault file sealed with the same key is accepted (no rollback
//     protection), and a deleted file means no secrets;
//   - the file size shows roughly how much is stored (padded to 256 bytes);
//   - two processes sharing one data directory can lose each other's writes.
package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// File format.
const (
	formatVersion = 1
	adLabel       = "security-goblin vault v1\x00"
	nonceSize     = 12
	padStep       = 256
	maxFile       = 1 << 20 // 1 MiB
	// MaxValue is the longest secret value, in bytes.
	MaxValue = 4096
	// MaxNames bounds how many secrets the vault holds.
	MaxNames = 256
	// FileName is the vault file's name in the data directory.
	FileName = "vault.json"
)

// Sentinel errors, matched with errors.Is.
var (
	ErrOtherKey = errors.New("the vault file was sealed with another master key")
	ErrDamaged  = errors.New("the vault file is damaged or was changed outside Security Goblin")
	ErrInvalid  = errors.New("invalid secret name or value")
	ErrNoKey    = errors.New("the master key is not loaded")
)

type vaultError struct {
	kind error
	msg  string
}

func (e *vaultError) Error() string { return e.msg }
func (e *vaultError) Unwrap() error { return e.kind }

func invalid(msg string) error { return &vaultError{ErrInvalid, msg} }

func damaged(path string) error {
	return &vaultError{ErrDamaged, fmt.Sprintf("the vault file %s is damaged or was changed outside Security Goblin; restore it from a backup or move it away", path)}
}

// Allowed reports whether name may be stored: exactly "notify.url" or
// "webhook.secret", or "pairing." followed by 1..64 of [a-z0-9._-].
// Everything else is refused.
func Allowed(name string) bool {
	if name == "notify.url" || name == "webhook.secret" {
		return true
	}
	rest, ok := strings.CutPrefix(name, "pairing.")
	if !ok || len(rest) < 1 || len(rest) > 64 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func checkName(name string) error {
	if !Allowed(name) {
		return invalid("a secret name is not allowed")
	}
	return nil
}

func checkValue(v string) error {
	if len(v) == 0 || len(v) > MaxValue || !utf8.ValidString(v) {
		return invalid("a secret value must be 1 to 4096 bytes of text")
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return invalid("a secret value must not hold control characters")
		}
	}
	return nil
}

// Store is the sealed vault file. It is safe for concurrent use and prints
// as "vault.Store".
type Store struct{ *storeRef }

type storeRef struct{ *storeState }

type storeState struct {
	path   string
	key    Key
	mu     sync.Mutex
	values map[string]string
}

// String gives "vault.Store".
func (s *Store) String() string { return "vault.Store" }

// GoString gives the same as String.
func (s *Store) GoString() string { return s.String() }

// Format gives the same as String for every verb and flag.
func (s *Store) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// LogValue gives the same as String in log/slog.
func (s *Store) LogValue() slog.Value { return slog.StringValue(s.String()) }

type envelope struct {
	Version int    `json:"version"`
	Key     string `json:"key"`
	Nonce   string `json:"nonce"`
	Data    string `json:"data"`
}

// Path is the vault file in dataDir.
func Path(dataDir string) string { return filepath.Join(dataDir, FileName) }

// Open reads the vault at path. A missing file is an empty vault. It always
// returns a Store; with an error the Store holds nothing and Apply refuses
// until the file is fixed (it re-reads the file every time).
func Open(path string, key Key) (*Store, error) {
	s := &Store{&storeRef{&storeState{path: path, key: key, values: map[string]string{}}}}
	m, err := load(path, key)
	if err != nil {
		return s, err
	}
	s.values = m
	return s, nil
}

// Get returns the secret name. It is for the code that uses the secret
// (signing a webhook, pairing), never for display.
func (s *Store) Get(name string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.values[name]
	return v, ok
}

// Has reports whether name is set, without its value: what a UI may show.
func (s *Store) Has(name string) bool {
	_, ok := s.Get(name)
	return ok
}

// Names returns the names that are set, sorted, without their values.
func (s *Store) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.values))
}

// Apply sets and removes secrets. Every name must pass Allowed and every set
// value checkValue; a name may not be both set and removed. Apply re-reads
// the file first (never overwriting a damaged one), then writes the new
// sealed file atomically (temp file 0600, fsync, rename, fsync directory).
// On any error nothing changes. Errors never hold values.
func (s *Store) Apply(set map[string]string, remove []string) error {
	for _, name := range slices.Sorted(maps.Keys(set)) {
		if err := checkName(name); err != nil {
			return err
		}
		if err := checkValue(set[name]); err != nil {
			return err
		}
	}
	for _, name := range remove {
		if err := checkName(name); err != nil {
			return err
		}
		if _, ok := set[name]; ok {
			return invalid("a secret is both set and removed")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	base, err := load(s.path, s.key)
	if err != nil {
		return err
	}
	next := maps.Clone(base)
	maps.Copy(next, set)
	for _, name := range remove {
		delete(next, name)
	}
	if len(next) > MaxNames {
		return invalid("the vault holds too many secrets")
	}
	if maps.Equal(next, base) {
		s.values = base
		return nil
	}
	raw, err := seal(next, s.key)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.path, raw); err != nil {
		return err
	}
	s.values = next
	return nil
}

func load(path string, key Key) (map[string]string, error) {
	if key.m == nil {
		return nil, ErrNoKey
	}
	if path == "" {
		return nil, errors.New("no vault file is set")
	}
	raw, _, err := readFile(path, maxFile, nil)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return map[string]string{}, nil
	case errors.Is(err, errNotRegular), errors.Is(err, errTooLarge):
		return nil, damaged(path)
	case err != nil:
		return nil, fmt.Errorf("cannot read the vault file %s", path)
	}
	return unseal(raw, key, path)
}

func adFor(id string) []byte {
	return fmt.Appendf(nil, "%sv%d\x00%s", adLabel, formatVersion, id)
}

func seal(values map[string]string, key Key) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	_, _ = rand.Read(nonce)
	return sealWith(values, key, nonce)
}

func sealWith(values map[string]string, key Key, nonce []byte) ([]byte, error) {
	if key.m == nil {
		return nil, ErrNoKey
	}
	var plain bytes.Buffer
	enc := json.NewEncoder(&plain)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(values); err != nil {
		return nil, errors.New("cannot encode the vault")
	}
	if r := plain.Len() % padStep; r != 0 {
		plain.Write(bytes.Repeat([]byte{' '}, padStep-r))
	}
	defer clear(plain.Bytes())
	data := key.m.aead.Seal(nil, nonce, plain.Bytes(), adFor(key.m.id))
	raw, err := json.Marshal(envelope{Version: formatVersion, Key: key.m.id,
		Nonce: base64.StdEncoding.EncodeToString(nonce), Data: base64.StdEncoding.EncodeToString(data)})
	if err != nil {
		return nil, errors.New("cannot encode the vault")
	}
	raw = append(raw, '\n')
	if len(raw) > maxFile {
		return nil, invalid("the vault would be larger than 1 MiB")
	}
	return raw, nil
}

// unseal accepts only the exact canonical envelope seal produces with key.
func unseal(raw []byte, key Key, path string) (map[string]string, error) {
	if key.m == nil {
		return nil, ErrNoKey
	}
	env, nonce, data, ok := parseEnvelope(raw)
	if !ok || len(data) < key.m.aead.Overhead() {
		return nil, damaged(path)
	}
	plain, err := key.m.aead.Open(nil, nonce, data, adFor(key.m.id))
	if err != nil {
		if env.Key != key.m.id {
			return nil, &vaultError{ErrOtherKey, fmt.Sprintf("the vault file %s was sealed with another master key (key ID %s, this key is %s)", path, env.Key, key.m.id)}
		}
		return nil, damaged(path)
	}
	defer clear(plain)
	if env.Key != key.m.id {
		return nil, damaged(path)
	}
	var m map[string]string
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, damaged(path)
	}
	if m == nil {
		m = map[string]string{}
	}
	if len(m) > MaxNames {
		return nil, damaged(path)
	}
	for name, v := range m {
		if checkName(name) != nil || checkValue(v) != nil {
			return nil, damaged(path)
		}
	}
	return m, nil
}

// gcmTagSize is the AES-GCM tag length: sealed data is never shorter.
const gcmTagSize = 16

// parseEnvelope checks the key-free outer format of a vault file: at most
// 1 MiB, exactly the canonical JSON envelope seal writes (no unknown or
// reordered fields, one trailing newline), format version 1, a key ID of
// 16 lower-case hex digits, a nonce of the right size and sealed data at
// least one tag long. It returns the envelope and the decoded nonce and data.
func parseEnvelope(raw []byte) (envelope, []byte, []byte, bool) {
	var env envelope
	if len(raw) > maxFile {
		return env, nil, nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return env, nil, nil, false
	}
	canon, err := json.Marshal(env)
	if err != nil || !bytes.Equal(raw, append(canon, '\n')) || env.Version != formatVersion {
		return env, nil, nil, false
	}
	nonce, ok1 := decodeB64(env.Nonce)
	data, ok2 := decodeB64(env.Data)
	if !isKeyID(env.Key) || !ok1 || !ok2 || len(nonce) != nonceSize || len(data) < gcmTagSize {
		return env, nil, nil, false
	}
	return env, nonce, data, true
}

// CheckFormat checks a vault file's outer format without the master key
// (the checks of parseEnvelope). It proves nothing about the contents: only
// an unseal with the key does. It returns ErrDamaged when the format is
// wrong.
func CheckFormat(raw []byte) error {
	if _, _, _, ok := parseEnvelope(raw); !ok {
		return ErrDamaged
	}
	return nil
}

func decodeB64(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

func isKeyID(s string) bool {
	return len(s) == 16 && strings.Trim(s, "0123456789abcdef") == ""
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".vault-*.tmp")
	if err != nil {
		return fmt.Errorf("cannot write the vault file in %s", dir)
	}
	tmp := f.Name()
	fail := func() error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("cannot write the vault file in %s", dir)
	}
	if err := f.Chmod(0o600); err != nil {
		return fail()
	}
	if _, err := f.Write(data); err != nil {
		return fail()
	}
	if err := f.Sync(); err != nil {
		return fail()
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("cannot write the vault file in %s", dir)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("cannot write the vault file in %s", dir)
	}
	syncDir(dir)
	return nil
}
