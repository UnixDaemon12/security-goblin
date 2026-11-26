package vault

// Adapted from Queue Goblin internal/vault (key.go), AGPL-3.0-or-later, same
// author. Labels changed to Security Goblin's; the key Mark is not ported.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const hiddenText = "[hidden]"

// maxKeyFile is the largest master key file read (4 KiB).
const maxKeyFile = 4 << 10

// Labels keep the key ID and the settings key apart from any other use of
// the master key.
const (
	idLabel       = "security-goblin vault key id v1\x00"
	settingsLabel = "security-goblin vault settings key v1"
)

// Environment names for the master key location.
const (
	EnvKeyFile        = "AEGIS_MASTER_KEY_FILE"
	EnvCredentialsDir = "CREDENTIALS_DIRECTORY" // systemd LoadCredential=
	CredentialName    = "aegis-master-key"
)

// Key is the 32-byte master key. It never prints: String, GoString, Format,
// MarshalJSON and MarshalText give "[hidden]". Only the key ID and the
// AES-256-GCM cipher derived from the key are kept; the buffers that held
// the key are cleared as far as Go allows. The zero Key is not a key.
type Key struct{ m *material }

type material struct {
	id   string
	aead cipher.AEAD
}

// ID returns the first 16 hex characters of SHA-256 over a fixed label plus
// the key: it identifies which key sealed a file without revealing it.
func (k Key) ID() string {
	if k.m == nil {
		return ""
	}
	return k.m.id
}

// String gives "[hidden]".
func (Key) String() string { return hiddenText }

// GoString gives "[hidden]".
func (Key) GoString() string { return hiddenText }

// Format gives "[hidden]" for every verb and flag.
func (Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, hiddenText) }

// MarshalJSON gives the JSON string "[hidden]".
func (Key) MarshalJSON() ([]byte, error) { return []byte(`"` + hiddenText + `"`), nil }

// MarshalText gives "[hidden]".
func (Key) MarshalText() ([]byte, error) { return []byte(hiddenText), nil }

func newKey(raw []byte) (Key, error) {
	if len(raw) != 32 {
		return Key{}, errors.New("the master key must be 32 bytes")
	}
	h := sha256.New()
	h.Write([]byte(idLabel))
	h.Write(raw)
	sum := h.Sum(nil)
	sub, err := hkdf.Key(sha256.New, raw, nil, settingsLabel, 32)
	if err != nil {
		return Key{}, errors.New("cannot derive the settings key")
	}
	defer clear(sub)
	block, err := aes.NewCipher(sub)
	if err != nil {
		return Key{}, errors.New("cannot derive the settings key")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return Key{}, errors.New("cannot derive the settings key")
	}
	return Key{&material{id: hex.EncodeToString(sum)[:16], aead: aead}}, nil
}

// ErrNoKeySet is returned by KeyPath when neither AEGIS_MASTER_KEY_FILE nor
// the systemd credential directory is set.
var ErrNoKeySet = errors.New("no master key: set " + EnvKeyFile + " or provide the systemd credential " + CredentialName)

// KeyPath decides where the master key lives: AEGIS_MASTER_KEY_FILE when
// set (created if absent), else $CREDENTIALS_DIRECTORY/aegis-master-key
// (systemd credential; never created, it is read-only). With neither set it
// is an error: there is no default inside the data directory. A path inside
// dataDir is refused, since a backup of the data directory would then hold
// both the sealed settings and their key.
func KeyPath(getenv func(string) string, dataDir string) (path string, create bool, err error) {
	if p := getenv(EnvKeyFile); p != "" {
		path, create = p, true
	} else if d := getenv(EnvCredentialsDir); d != "" {
		path = filepath.Join(d, CredentialName)
	} else {
		return "", false, ErrNoKeySet
	}
	if !filepath.IsAbs(path) {
		return "", false, errors.New("the master key path must be absolute")
	}
	if resolved, ok := resolve(path); ok {
		path = resolved
	}
	if dataDir != "" && inside(path, dataDir) {
		return "", false, errors.New("the master key file must live outside the data directory")
	}
	return path, create, nil
}

// resolve evaluates every existing link in path. For a missing leaf, it
// evaluates the parent and preserves the leaf name.
func resolve(path string) (string, bool) {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved, true
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return path, false
	}
	return filepath.Join(parent, filepath.Base(path)), true
}

// inside reports whether path is dir or under it, lexically and after
// resolving symbolic links where they exist.
func inside(path, dir string) bool {
	check := func(p, d string) bool {
		rel, err := filepath.Rel(d, p)
		return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
	}
	p, d := filepath.Clean(path), filepath.Clean(dir)
	if check(p, d) {
		return true
	}
	rd, ok1 := resolve(d)
	rp, ok2 := resolve(p)
	if ok1 && ok2 {
		return check(rp, rd)
	}
	return false
}

// LoadKey reads the master key from path. The file holds 32 bytes as
// standard base64 (44 characters) or hex (64), with optional surrounding
// white space and a UTF-8 BOM; nothing else. It must be a regular file of at
// most 4 KiB (symbolic links are followed, for systemd credentials and
// container secrets), opened without blocking so a FIFO is refused. A file
// with any group or other permission bit, or owned by anyone but the running
// user or root, is refused before it is read (see keyAccess for the one ACL
// case accepted), as is an all-zero key.
//
// When create is true and the file does not exist, a new random key is
// written with O_CREATE|O_EXCL and mode 0400. An existing file is never
// overwritten. Errors name the path but never hold key material.
func LoadKey(path string, create bool) (key Key, created bool, err error) {
	if path == "" {
		return Key{}, false, errors.New("no master key file is set")
	}
	key, err = readKey(path)
	switch {
	case err == nil:
		return key, false, nil
	case !errors.Is(err, fs.ErrNotExist):
		return Key{}, false, err
	case !create:
		return Key{}, false, fmt.Errorf("the master key file %s does not exist", path)
	}
	key, err = createKey(path)
	if errors.Is(err, fs.ErrExist) {
		key, err = readKey(path)
		if errors.Is(err, fs.ErrNotExist) {
			return Key{}, false, fmt.Errorf("the master key file %s is a broken link", path)
		}
		return key, false, err
	}
	if err != nil {
		return Key{}, false, err
	}
	return key, true, nil
}

func readKey(path string) (Key, error) {
	var access error
	b, _, err := readFile(path, maxKeyFile, func(f *os.File, info fs.FileInfo) error {
		access = keyFileAccess(path, f, info, uint32(os.Geteuid()))
		return access
	})
	switch {
	case access != nil:
		return Key{}, access
	case errors.Is(err, fs.ErrNotExist):
		return Key{}, err
	case errors.Is(err, errNotRegular):
		return Key{}, fmt.Errorf("the master key file %s is not a regular file", path)
	case errors.Is(err, errTooLarge):
		return Key{}, fmt.Errorf("the master key file %s is larger than 4 KiB", path)
	case err != nil:
		return Key{}, fmt.Errorf("cannot read the master key file %s", path)
	}
	defer clear(b)
	raw, ok := parseKey(b)
	if !ok {
		return Key{}, fmt.Errorf("the master key file %s must hold 32 bytes as base64 (44 characters) or hex (64 characters)", path)
	}
	defer clear(raw)
	if bytes.Count(raw, []byte{0}) == len(raw) {
		return Key{}, fmt.Errorf("the master key file %s holds a key of all zeros", path)
	}
	return newKey(raw)
}

// parseKey accepts exactly a 44-character standard base64 or 64-character
// hex encoding of 32 bytes, after an optional UTF-8 BOM and surrounding
// ASCII white space.
func parseKey(b []byte) ([]byte, bool) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	b = bytes.Trim(b, " \t\r\n\v\f")
	switch len(b) {
	case 44:
		raw := make([]byte, base64.StdEncoding.DecodedLen(len(b)))
		n, err := base64.StdEncoding.Strict().Decode(raw, b)
		if err != nil || n != 32 || base64.StdEncoding.EncodeToString(raw[:32]) != string(b) {
			clear(raw)
			return nil, false
		}
		return raw[:32], true
	case 64:
		raw := make([]byte, 32)
		if _, err := hex.Decode(raw, b); err != nil {
			clear(raw)
			return nil, false
		}
		return raw, true
	}
	return nil, false
}

func createKey(path string) (Key, error) {
	raw := make([]byte, 32)
	defer clear(raw)
	_, _ = rand.Read(raw) // never fails: crypto/rand crashes the program instead
	text := make([]byte, base64.StdEncoding.EncodedLen(len(raw))+1)
	defer clear(text)
	base64.StdEncoding.Encode(text, raw)
	text[len(text)-1] = '\n'
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_CLOEXEC, 0o400)
	if errors.Is(err, fs.ErrExist) {
		return Key{}, err
	}
	if err != nil {
		return Key{}, fmt.Errorf("cannot create the master key file %s", path)
	}
	fail := func() (Key, error) {
		_ = f.Close()
		_ = os.Remove(path) // created above with O_EXCL, so it is ours
		return Key{}, fmt.Errorf("cannot write the master key file %s", path)
	}
	if err := f.Chmod(0o400); err != nil {
		return fail()
	}
	if _, err := f.Write(text); err != nil {
		return fail()
	}
	if err := f.Sync(); err != nil {
		return fail()
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return Key{}, fmt.Errorf("cannot write the master key file %s", path)
	}
	syncDir(filepath.Dir(path))
	return newKey(raw)
}

var (
	errNotRegular = errors.New("not a regular file")
	errTooLarge   = errors.New("file too large")
	errChanged    = errors.New("file changed while opening")
)

// readFile reads a regular file of at most limit bytes: the path is checked
// before opening (a FIFO or device is never opened) and the open file after.
// check, when not nil, runs on the open file before anything is read; its
// error is returned as is.
func readFile(path string, limit int64, check func(*os.File, fs.FileInfo) error) ([]byte, fs.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errNotRegular
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !opened.Mode().IsRegular() {
		return nil, nil, errNotRegular
	}
	if !os.SameFile(info, opened) {
		return nil, nil, errChanged
	}
	info = opened
	if check != nil {
		if err := check(f, info); err != nil {
			return nil, info, err
		}
	}
	if info.Size() > limit {
		return nil, info, errTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(b)) > limit {
		clear(b)
		return nil, info, errTooLarge
	}
	return b, info, nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
