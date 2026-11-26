package kit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// PublicKey is an Ed25519 identity public key, as it goes on the wire.
type PublicKey [32]byte

// KeyID is the first 16 bytes of SHA-256(frame("homelab/1 key-id v1",
// public key)) (6.1).
type KeyID [16]byte

// PairID names a pair record: 16 random bytes chosen at Allow (6.1).
type PairID [16]byte

// ID is the key's KeyID.
func (p PublicKey) ID() KeyID {
	sum := sha256.Sum256(mustFrame(LabelKeyID, p[:]))
	var id KeyID
	copy(id[:], sum[:16])
	return id
}

// fingerprintEnc is Crockford's alphabet in RFC 4648 bit order, without
// padding: 16 bytes give 26 characters, the last carrying two zero bits.
var fingerprintEnc = base32.NewEncoding(crockford).WithPadding(base32.NoPadding)

// Fingerprint is the key ID in Crockford base32: 26 characters (6.1).
func (id KeyID) Fingerprint() string { return fingerprintEnc.EncodeToString(id[:]) }

// Grouped is the fingerprint in groups of four, as screens show it.
func (id KeyID) Grouped() string {
	fp := id.Fingerprint()
	var b strings.Builder
	for i := 0; i < len(fp); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(fp[i:min(i+4, len(fp))])
	}
	return b.String()
}

// ShortID is the first 8 characters of the fingerprint (6.1).
func (id KeyID) ShortID() string { return id.Fingerprint()[:8] }

// ParseFingerprint reads a fingerprint in its canonical form only: 26
// uppercase Crockford characters, the two trailing bits zero.
func ParseFingerprint(s string) (KeyID, error) {
	var id KeyID
	if len(s) != 26 {
		return id, malformed("a fingerprint is 26 characters")
	}
	b, err := fingerprintEnc.DecodeString(s)
	if err != nil || len(b) != 16 || fingerprintEnc.EncodeToString(b) != s {
		return id, malformed("not a canonical fingerprint")
	}
	copy(id[:], b)
	return id, nil
}

// Equal compares two key IDs in constant time.
func (id KeyID) Equal(o KeyID) bool { return subtle.ConstantTimeCompare(id[:], o[:]) == 1 }

// smallOrderY are the y coordinates (little-endian, sign bit clear) of
// the eight points of small order on edwards25519: y = 0, 1, p-1 and the
// two y values of the points of order 8.
var smallOrderY = [][32]byte{
	{},
	{1},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
}

// ParsePublicKey reads an Ed25519 public key strictly: exactly 32 bytes, a
// canonical encoding (y below 2^255 - 19), and not one of the eight points
// of small order, whatever its sign bit. Another encoding of the same
// point would give the same key another key ID.
func ParsePublicKey(b []byte) (PublicKey, error) {
	var p PublicKey
	if len(b) != 32 {
		return p, malformed("an Ed25519 public key is 32 bytes")
	}
	copy(p[:], b)
	y := p
	y[31] &= 0x7f
	if !belowP(y) {
		return PublicKey{}, malformed("an Ed25519 public key not in canonical form")
	}
	for _, s := range smallOrderY {
		if y == s {
			return PublicKey{}, weak("an Ed25519 public key of small order")
		}
	}
	return p, nil
}

// belowP reports whether the little-endian value v is below 2^255 - 19.
func belowP(v [32]byte) bool {
	if v[31] < 0x7f {
		return true
	}
	if v[31] > 0x7f {
		return false
	}
	for i := 30; i >= 1; i-- {
		if v[i] != 0xff {
			return true
		}
	}
	return v[0] < 0xed
}

// Identity is a tool's Ed25519 identity key. It prints as "kit.Identity"
// for every fmt verb and in log/slog, and holds the private key two
// pointers deep. The zero Identity holds no key: signing with it fails.
type Identity struct{ key **identityState }

// identityState is what an Identity holds.
type identityState struct {
	priv ed25519.PrivateKey
	pub  PublicKey
	id   KeyID
}

// String gives "kit.Identity".
func (Identity) String() string { return "kit.Identity" }

// GoString gives "kit.Identity".
func (i Identity) GoString() string { return i.String() }

// Format gives "kit.Identity" for every verb and flag.
func (i Identity) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, i.String()) }

// LogValue gives "kit.Identity" in log/slog.
func (i Identity) LogValue() slog.Value { return slog.StringValue(i.String()) }

// NewIdentity makes a new identity key from a seed drawn from the system's
// CSPRNG.
func NewIdentity() Identity {
	seed := make([]byte, ed25519.SeedSize)
	defer clear(seed)
	_, _ = rand.Read(seed) // never fails: crypto/rand crashes the program instead
	id, _ := identityFromSeed(seed)
	return id
}

// identityFromSeed rebuilds an identity from its 32-byte seed (RFC 8032),
// as the seal holds it and the vectors give it.
func identityFromSeed(seed []byte) (Identity, error) {
	if len(seed) != ed25519.SeedSize {
		return Identity{}, malformed("an Ed25519 seed is 32 bytes")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	var pub PublicKey
	copy(pub[:], priv[32:])
	if _, err := ParsePublicKey(pub[:]); err != nil {
		clear(priv)
		return Identity{}, err
	}
	st := &identityState{priv: priv, pub: pub, id: pub.ID()}
	return Identity{&st}, nil
}

func (i Identity) state() *identityState {
	if i.key == nil || *i.key == nil {
		return nil
	}
	return *i.key
}

// Public is the identity's public key; the zero Identity gives zeros.
func (i Identity) Public() PublicKey {
	if st := i.state(); st != nil {
		return st.pub
	}
	return PublicKey{}
}

// ID is the identity's key ID.
func (i Identity) ID() KeyID {
	if st := i.state(); st != nil {
		return st.id
	}
	return KeyID{}
}

// Erase clears the private key, as far as Go allows, in every copy of
// this Identity.
func (i Identity) Erase() {
	if st := i.state(); st != nil {
		clear(st.priv)
		*i.key = nil
	}
}

func (i Identity) sign(msg []byte) ([64]byte, error) {
	var sig [64]byte
	st := i.state()
	if st == nil {
		return sig, malformed("no identity key")
	}
	copy(sig[:], ed25519.Sign(st.priv, msg))
	return sig, nil
}

// seed is a copy of the private key's seed, for sealing; the caller
// clears it.
func (i Identity) seed() []byte {
	st := i.state()
	if st == nil {
		return nil
	}
	return st.priv.Seed()
}

// verify checks an Ed25519 signature by pub over msg.
func verify(pub PublicKey, msg []byte, sig [64]byte) bool {
	return ed25519.Verify(pub[:], msg, sig[:])
}
