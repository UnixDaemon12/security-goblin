// Package pairstore keeps Security Goblin's suite pairing state at rest
// (docs/pairing.md 6.7, Queue Goblin's spec) in the two stores the product
// already has:
//
//   - the sealed vault (internal/vault) holds the one secret: a random
//     32-byte pairing master, under the vault name "pairing.master". The
//     vault itself is sealed with the master key, which internal/vault
//     refuses to keep inside the data directory;
//   - the settings table of internal/store holds the provider's records
//     (pair records, grants, epochs, generations and the identity keys
//     sealed again with the kit's Sealer), as one AES-256-GCM blob under
//     a key derived from the pairing master, split into chunks.
//
// The settings hold no readable secret: the identity keys inside the blob
// are sealed twice (the kit's Sealer, slot-bound, then the records AEAD),
// and the records are sealed too, so a write to the database alone cannot
// add a pair, a grant or a key (the AEAD refuses it and pairing stays off).
//
// Writes are atomic through double buffering: a save writes every chunk of
// the slot that is not current, then flips one pointer setting. A crash
// before the flip leaves the previous state intact. The store keeps no
// cache: Load reads the pointer and the slot it names.
//
// What is NOT protected: anyone holding both the master key and the data
// directory reads everything (6.7, out of scope); an older database copy
// sealed under the same pairing master is accepted (rollback), which the
// provider's generation checks detect only as the spec describes (6.7).
//
// Restores: when the settings store reports a database lineage (store.Store
// does; "aegis restore" gives every restored copy a new one), the Store
// records, per space, the lineage the records were last confirmed under
// (setting "suite.<space>.lineage"). Restored reports a lineage that
// changed since, and the provider then holds every live pairing until an
// admin confirms it (RC-SUITE-1). A database file copied back by hand
// keeps its lineage and is not detected.
//
// Adapted from Queue Goblin internal/suite/store (AGPL-3.0-or-later, same
// author): the file is replaced by the vault and the settings table.
package pairstore

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Settings is the part of store.Store this package uses.
type Settings interface {
	GetSetting(ctx context.Context, key string) (string, bool, error)
	PutSetting(ctx context.Context, key, value string) error
}

// Secrets is the part of *vault.Store this package uses.
type Secrets interface {
	Get(name string) (string, bool)
	Apply(set map[string]string, remove []string) error
}

// Names in the vault and the settings table.
const (
	// SecretName is the vault name of the pairing master.
	SecretName = "pairing.master"
	// PointerKey is the provider space's pointer setting.
	PointerKey = "suite.pairs.current"
)

// Spaces keep two record sets apart under one pairing master: the
// provider's pair records and the consumer's links. Each has its own
// settings keys ("suite.<space>.current", "suite.<space>.<slot>.<i>") and
// its own additional data, so a blob of one never opens as the other.
const (
	SpaceProvider = "pairs"
	SpaceConsumer = "links"
)

// Bounds.
const (
	// MaxRecords caps the records plaintext. A save over it is refused
	// (ErrTooLarge) and the provider answers busy rather than lose state.
	MaxRecords = 128 << 10
	// chunkLen is the base64url text per setting: within the SQLite
	// store's 4,096-byte setting limit.
	chunkLen = 4000
	// maxChunks bounds a slot.
	maxChunks = ((MaxRecords+overhead)*4/3 + 3 + chunkLen - 1) / chunkLen
	// opTimeout bounds every settings call.
	opTimeout = 15 * time.Second
)

const (
	fileVersion = 1
	nonceLen    = 12
	overhead    = 1 + nonceLen + 16
	recordsInfo = "security-goblin suite pairs v1"
)

func base64Len(n int) int { return base64.RawURLEncoding.EncodedLen(n) }

// Errors, each a fixed text holding no byte of the state.
var (
	ErrNoSecrets = errors.New("pairing needs the sealed vault and the settings store")
	ErrDamaged   = errors.New("the pairing records do not open: they are damaged, were changed outside Security Goblin, or were sealed with another pairing master. Pairing stays off until they are restored")
	ErrNoMaster  = errors.New("pairing records exist but the vault holds no pairing master: pairing stays off; it never makes a new key over records it cannot open")
	ErrTooLarge  = errors.New("the pairing records are larger than 128 KiB")
	ErrRead      = errors.New("the pairing records cannot be read")
	ErrWrite     = errors.New("the pairing records cannot be written")
	// ErrUnsettled: the pointer write reported store.ErrUncertain and the
	// re-read that should settle it failed, so the database may hold
	// either the old or the new state. It is not ErrWrite: a caller must
	// not assume nothing changed. It reports Unsettled() true, which the
	// provider checks without importing this package (P2-3).
	ErrUnsettled error = unsettledError{}
)

type unsettledError struct{}

func (unsettledError) Error() string {
	return "the pairing records may or may not hold the last change: the write's outcome is unknown and they could not be read back"
}

// Unsettled reports that the outcome of the last write is unknown.
func (unsettledError) Unsettled() bool { return true }

// Store is the pairing records store. It prints as "pairstore.Store" for
// every fmt verb and in log/slog and keeps its ciphers two pointers deep.
// Its methods are safe for concurrent use; saves are serialised.
type Store struct{ key **storeState }

type storeState struct {
	mu       sync.Mutex
	space    string
	settings Settings
	aead     cipher.AEAD
	sealer   kit.Sealer
}

// String gives "pairstore.Store".
func (Store) String() string { return "pairstore.Store" }

// GoString gives "pairstore.Store".
func (s Store) GoString() string { return s.String() }

// Format gives "pairstore.Store" for every verb and flag.
func (s Store) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// LogValue gives "pairstore.Store" in log/slog.
func (s Store) LogValue() slog.Value { return slog.StringValue(s.String()) }

func (s *Store) state() *storeState { return *s.key }

// Open makes the Store. When the vault holds no pairing master it makes one
// and seals it into the vault, but only when no records pointer exists:
// records without their master are refused (ErrNoMaster), never replaced.
// The caller opens the vault only with a master key kept outside the data
// directory (vault.KeyPath refuses one inside it, 6.7).
func Open(secrets Secrets, settings Settings) (*Store, error) {
	return OpenSpace(secrets, settings, SpaceProvider)
}

// OpenSpace is Open for one of the spaces (SpaceProvider, SpaceConsumer).
func OpenSpace(secrets Secrets, settings Settings, space string) (*Store, error) {
	if secrets == nil || settings == nil || (space != SpaceProvider && space != SpaceConsumer) {
		return nil, ErrNoSecrets
	}
	master, err := loadMaster(secrets, settings)
	if err != nil {
		return nil, err
	}
	defer clear(master)
	k, err := hkdf.Key(sha256.New, master, nil, recordsInfo, 32)
	if err != nil {
		return nil, ErrDamaged
	}
	defer clear(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, ErrDamaged
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDamaged
	}
	sealer, err := kit.NewSealer(master)
	if err != nil {
		return nil, ErrDamaged
	}
	st := &storeState{space: space, settings: settings, aead: aead, sealer: sealer}
	return &Store{&st}, nil
}

func loadMaster(secrets Secrets, settings Settings) ([]byte, error) {
	if text, ok := secrets.Get(SecretName); ok {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
		if err != nil || len(raw) != 32 || allZero(raw) || base64.RawURLEncoding.EncodeToString(raw) != text {
			clear(raw)
			return nil, ErrDamaged
		}
		return raw, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	for _, space := range []string{SpaceProvider, SpaceConsumer} {
		if _, found, err := settings.GetSetting(ctx, pointerKey(space)); err != nil {
			return nil, ErrRead
		} else if found {
			return nil, ErrNoMaster
		}
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // never fails: crypto/rand crashes the program instead
	if err := secrets.Apply(map[string]string{SecretName: base64.RawURLEncoding.EncodeToString(raw)}, nil); err != nil {
		clear(raw)
		return nil, ErrWrite
	}
	return raw, nil
}

func allZero(b []byte) bool {
	var or byte
	for _, c := range b {
		or |= c
	}
	return or == 0
}

// pointer is the parsed pointer setting: "v1 <slot> <chunks> <seq>".
type pointer struct {
	slot   string // "a" or "b"
	chunks int
	seq    uint64
}

func (p pointer) text() string {
	return "v1 " + p.slot + " " + strconv.Itoa(p.chunks) + " " + strconv.FormatUint(p.seq, 10)
}

func parsePointer(s string) (pointer, error) {
	f := strings.Split(s, " ")
	if len(f) != 4 || f[0] != "v1" || (f[1] != "a" && f[1] != "b") {
		return pointer{}, ErrDamaged
	}
	n, err := strconv.Atoi(f[2])
	if err != nil || n < 1 || n > maxChunks || strconv.Itoa(n) != f[2] {
		return pointer{}, ErrDamaged
	}
	seq, err := strconv.ParseUint(f[3], 10, 64)
	if err != nil || seq < 1 || strconv.FormatUint(seq, 10) != f[3] {
		return pointer{}, ErrDamaged
	}
	return pointer{slot: f[1], chunks: n, seq: seq}, nil
}

func pointerKey(space string) string { return "suite." + space + ".current" }

func lineageKey(space string) string { return "suite." + space + ".lineage" }

// lineager is the part of store.Store that names the database's lineage.
type lineager interface{ Lineage() string }

// validLineage is the store's form: 32 lower-case hex characters.
func validLineage(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Restored reports whether the records were last confirmed under another
// database lineage than the current one: the database was restored from a
// backup since. It is false when the settings store names no lineage, or
// when none was recorded yet (records written by an earlier version). A
// recorded value that is not a lineage counts as restored (fail closed).
func (s *Store) Restored() (bool, error) {
	st := s.state()
	l, ok := st.settings.(lineager)
	if !ok || !validLineage(l.Lineage()) {
		return false, nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	v, found, err := st.settings.GetSetting(ctx, lineageKey(st.space))
	switch {
	case err != nil:
		return false, ErrRead
	case !found:
		return false, nil
	}
	return v != l.Lineage(), nil
}

// MarkLineage records the current database lineage as the one the records
// are confirmed under. The provider calls it only once the records that
// answer a restore are durable. A settings store without a lineage makes
// it a no-op.
func (s *Store) MarkLineage() error {
	st := s.state()
	l, ok := st.settings.(lineager)
	if !ok || !validLineage(l.Lineage()) {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	if err := st.settings.PutSetting(ctx, lineageKey(st.space), l.Lineage()); err != nil {
		return ErrWrite
	}
	return nil
}

func chunkKey(space, slot string, i int) string {
	return "suite." + space + "." + slot + "." + strconv.Itoa(i)
}

// additional binds a blob to its space, slot, sequence and chunk count,
// so no other space or slot, an older chunk set or any other blob opens
// in its place.
func additional(space string, p pointer) []byte {
	return []byte(recordsInfo + "\x00" + space + "\x00" + p.text())
}

// readPointer reads the pointer; found is false before the first save.
func (st *storeState) readPointer(ctx context.Context) (pointer, bool, error) {
	text, found, err := st.settings.GetSetting(ctx, pointerKey(st.space))
	if err != nil {
		return pointer{}, false, ErrRead
	}
	if !found {
		return pointer{}, false, nil
	}
	p, err := parsePointer(text)
	if err != nil {
		return pointer{}, false, err
	}
	return p, true, nil
}

// Load reads and opens the records. Before the first save it gives nil and
// no error: nothing was paired yet. Anything that does not open is refused
// with a fixed error.
func (s *Store) Load() ([]byte, error) {
	st := s.state()
	st.mu.Lock()
	defer st.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	p, found, err := st.readPointer(ctx)
	if err != nil || !found {
		return nil, err
	}
	return st.read(ctx, p)
}

func (st *storeState) read(ctx context.Context, p pointer) ([]byte, error) {
	var b strings.Builder
	for i := 0; i < p.chunks; i++ {
		part, ok, err := st.settings.GetSetting(ctx, chunkKey(st.space, p.slot, i))
		switch {
		case err != nil:
			return nil, ErrRead
		case !ok || len(part) == 0 || len(part) > chunkLen || (i < p.chunks-1 && len(part) != chunkLen):
			return nil, ErrDamaged
		}
		b.WriteString(part)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(b.String())
	if err != nil || len(raw) < overhead || len(raw) > MaxRecords+overhead || raw[0] != fileVersion {
		return nil, ErrDamaged
	}
	plain, err := st.aead.Open(nil, raw[1:1+nonceLen], raw[1+nonceLen:], additional(st.space, p))
	if err != nil {
		return nil, ErrDamaged
	}
	return plain, nil
}

// Save seals plain with a fresh nonce, writes it to the slot that is not
// current and then flips the pointer. It returns only after the pointer is
// written (the settings store commits with synchronous=FULL), so a caller
// that answers after Save answers only what is durable (6.7).
func (s *Store) Save(plain []byte) error {
	if len(plain) > MaxRecords {
		return ErrTooLarge
	}
	st := s.state()
	st.mu.Lock()
	defer st.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	cur, found, err := st.readPointer(ctx)
	if err != nil {
		// A pointer that does not parse is never overwritten: the records
		// it names may be the only copy.
		if errors.Is(err, ErrDamaged) {
			return ErrDamaged
		}
		return ErrWrite
	}
	next := pointer{slot: "a", seq: 1}
	if found {
		if cur.seq == ^uint64(0) {
			return ErrWrite
		}
		next.seq = cur.seq + 1
		if cur.slot == "a" {
			next.slot = "b"
		}
	}
	sealedLen := overhead + len(plain)
	next.chunks = (base64Len(sealedLen) + chunkLen - 1) / chunkLen
	var nonce [nonceLen]byte
	_, _ = rand.Read(nonce[:]) // never fails: crypto/rand crashes the program instead
	out := make([]byte, 0, sealedLen)
	out = append(out, fileVersion)
	out = append(out, nonce[:]...)
	out = st.aead.Seal(out, nonce[:], plain, additional(st.space, next))
	text := base64.RawURLEncoding.EncodeToString(out)
	for i := 0; i < next.chunks; i++ {
		end := min((i+1)*chunkLen, len(text))
		if err := st.settings.PutSetting(ctx, chunkKey(st.space, next.slot, i), text[i*chunkLen:end]); err != nil {
			return ErrWrite
		}
	}
	if err := st.settings.PutSetting(ctx, pointerKey(st.space), next.text()); errors.Is(err, store.ErrUncertain) {
		reloadCtx, reloadCancel := context.WithTimeout(context.Background(), opTimeout)
		defer reloadCancel()
		got, found, readErr := st.readPointer(reloadCtx)
		switch {
		case readErr != nil:
			// The outcome cannot be settled: the new pointer may be durable.
			return ErrUnsettled
		case !found || got != next:
			// The durable pointer is not the new one: the flip did not
			// happen and the old state stands.
			return ErrWrite
		}
		durable, loadErr := st.read(reloadCtx, got)
		if loadErr == nil && bytes.Equal(durable, plain) {
			return nil
		}
		// The new pointer is durable but its records do not read back as
		// written: neither the old nor the new state can be assumed.
		return ErrUnsettled
	} else if err != nil {
		return ErrWrite
	}
	return nil
}

// SealIdentity seals an identity key for slot (kit.SlotIdentity or
// kit.SlotOldIdentity) with a fresh nonce (6.7).
func (s *Store) SealIdentity(slot string, id kit.Identity) ([]byte, error) {
	return s.state().sealer.Seal(slot, id)
}

// OpenIdentity opens a blob sealed for slot that must hold the key whose
// ID is want. It never makes a key in place of one it cannot open.
func (s *Store) OpenIdentity(slot string, want kit.KeyID, blob []byte) (kit.Identity, error) {
	return s.state().sealer.Open(slot, want, blob)
}
