package kit

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
)

// Seal slots (6.7): the additional data names one, so a blob cannot be
// moved to another.
const (
	SlotIdentity    = "identity"
	SlotOldIdentity = "old-identity"
	SlotWebhook     = "webhook"
)

// Sealed blob layout (6.7): a version byte, a fresh random 96-bit nonce,
// then the AES-256-GCM ciphertext of the 32-byte Ed25519 seed with its tag.
const (
	sealVersion = 1
	sealNonce   = 12
	SealedLen   = 1 + sealNonce + 32 + 16
)

// Sealer seals identity keys at rest (6.7) under HKDF-SHA-256(IKM =
// master key, no salt, "homelab/1 identity seal v1"), with a fresh random
// nonce per seal: the pattern internal/vault uses for settings, never the
// all-zero nonce of the pairing boxes and responses. It prints as
// "kit.Sealer" for every fmt verb and in log/slog, two pointers deep.
type Sealer struct{ key **sealerState }

// sealerState is what a Sealer holds.
type sealerState struct{ aead cipher.AEAD }

// String gives "kit.Sealer".
func (Sealer) String() string { return "kit.Sealer" }

// GoString gives "kit.Sealer".
func (s Sealer) GoString() string { return s.String() }

// Format gives "kit.Sealer" for every verb and flag.
func (s Sealer) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// LogValue gives "kit.Sealer" in log/slog.
func (s Sealer) LogValue() slog.Value { return slog.StringValue(s.String()) }

// NewSealer derives the seal key from the 32-byte master key. The caller
// clears its copy of the master key; the Sealer keeps only the derived
// cipher. A tool whose master key sits inside its data directory must not
// make one (6.7): that check is the caller's, at start.
func NewSealer(master []byte) (Sealer, error) {
	if len(master) != 32 || isZero(master) {
		return Sealer{}, malformed("a master key is 32 bytes, not all zero")
	}
	k, err := hkdf.Key(sha256.New, master, nil, infoSeal, 32)
	if err != nil {
		return Sealer{}, malformed("HKDF")
	}
	defer clear(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return Sealer{}, malformed("AES")
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		return Sealer{}, malformed("GCM")
	}
	st := &sealerState{aead: a}
	return Sealer{&st}, nil
}

func sealAD(slot string, id KeyID) ([]byte, error) {
	switch slot {
	case SlotIdentity, SlotOldIdentity, SlotWebhook:
		return mustFrame(LabelSeal, []byte(slot), id[:]), nil
	}
	return nil, malformed("unknown seal slot")
}

// Seal seals an identity key's seed for slot, with a fresh random nonce:
// sealing the same key twice gives different blobs.
func (s Sealer) Seal(slot string, id Identity) ([]byte, error) {
	var nonce [sealNonce]byte
	_, _ = rand.Read(nonce[:]) // never fails: crypto/rand crashes the program instead
	return s.sealWith(slot, id, nonce)
}

func (s Sealer) sealWith(slot string, id Identity, nonce [sealNonce]byte) ([]byte, error) {
	if s.key == nil || *s.key == nil {
		return nil, malformed("no sealer")
	}
	ad, err := sealAD(slot, id.ID())
	if err != nil {
		return nil, err
	}
	seed := id.seed()
	if seed == nil {
		return nil, malformed("no identity key")
	}
	defer clear(seed)
	out := make([]byte, 0, SealedLen)
	out = append(out, sealVersion)
	out = append(out, nonce[:]...)
	return (*s.key).aead.Seal(out, nonce[:], seed, ad), nil
}

// Open opens a blob sealed for slot that must hold the key whose ID is
// want. A blob of another layout or version is malformed; one that does
// not open (another master key, another slot or key ID, a changed byte)
// fails to verify. It never makes a new key in place of one it cannot
// open (6.7).
func (s Sealer) Open(slot string, want KeyID, blob []byte) (Identity, error) {
	if s.key == nil || *s.key == nil {
		return Identity{}, malformed("no sealer")
	}
	ad, err := sealAD(slot, want)
	if err != nil {
		return Identity{}, err
	}
	if len(blob) != SealedLen || blob[0] != sealVersion {
		return Identity{}, malformed("not a sealed identity key of this version")
	}
	seed, err := (*s.key).aead.Open(nil, blob[1:1+sealNonce], blob[1+sealNonce:], ad)
	if err != nil {
		return Identity{}, badSig("the sealed identity key does not open")
	}
	defer clear(seed)
	id, err := identityFromSeed(seed)
	if err != nil {
		return Identity{}, err
	}
	if !id.ID().Equal(want) {
		id.Erase()
		return Identity{}, mismatch("the sealed key is not the key named")
	}
	return id, nil
}
