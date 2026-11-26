package kit

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
)

// Ephemeral is a one-use X25519 key pair: e_c and e_p in pairing (3.2),
// x_req and x_resp in the signed exchange (6.2, 6.3). Only its public half
// leaves it. It prints as "kit.Ephemeral" for every fmt verb and in
// log/slog, and holds the private half two pointers deep; Erase drops it.
type Ephemeral struct{ key **ephemeralState }

// ephemeralState is what an Ephemeral holds.
type ephemeralState struct {
	priv [32]byte
	pub  [32]byte
}

// String gives "kit.Ephemeral".
func (Ephemeral) String() string { return "kit.Ephemeral" }

// GoString gives "kit.Ephemeral".
func (e Ephemeral) GoString() string { return e.String() }

// Format gives "kit.Ephemeral" for every verb and flag.
func (e Ephemeral) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, e.String()) }

// LogValue gives "kit.Ephemeral" in log/slog.
func (e Ephemeral) LogValue() slog.Value { return slog.StringValue(e.String()) }

// NewEphemeral draws a fresh X25519 key pair from the system's CSPRNG.
func NewEphemeral() Ephemeral {
	var b [32]byte
	defer clear(b[:])
	_, _ = rand.Read(b[:]) // never fails: crypto/rand crashes the program instead
	e, _ := ephemeralFrom(b[:])
	return e
}

// ephemeralFrom makes the key pair of a given private scalar (RFC 7748),
// for the vectors.
func ephemeralFrom(priv []byte) (Ephemeral, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return Ephemeral{}, malformed("an X25519 private key is 32 bytes")
	}
	st := &ephemeralState{}
	copy(st.priv[:], priv)
	copy(st.pub[:], k.PublicKey().Bytes())
	return Ephemeral{&st}, nil
}

func (e Ephemeral) state() *ephemeralState {
	if e.key == nil || *e.key == nil {
		return nil
	}
	return *e.key
}

// Public is the public half, the only half that goes on the wire or into
// a commit, a hash or a transcript.
func (e Ephemeral) Public() [32]byte {
	if st := e.state(); st != nil {
		return st.pub
	}
	return [32]byte{}
}

// Erase clears the private half in every copy of this Ephemeral.
func (e Ephemeral) Erase() {
	if st := e.state(); st != nil {
		clear(st.priv[:])
		*e.key = nil
	}
}

// shared is X25519(own private, peer). The peer's key must be canonical
// (CheckX25519), and an all-zero shared secret aborts (3.1).
func (e Ephemeral) shared(peer [32]byte) ([]byte, error) {
	st := e.state()
	if st == nil {
		return nil, malformed("no ephemeral key")
	}
	if err := CheckX25519(peer[:]); err != nil {
		return nil, err
	}
	k, err := ecdh.X25519().NewPrivateKey(st.priv[:])
	if err != nil {
		return nil, malformed("no ephemeral key")
	}
	pk, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return nil, malformed("an X25519 public key is 32 bytes")
	}
	out, err := k.ECDH(pk)
	if err != nil || subtle.ConstantTimeCompare(out, make([]byte, len(out))) == 1 {
		clear(out)
		return nil, weak("the X25519 shared secret is all zero")
	}
	return out, nil
}

// CheckX25519 refuses an X25519 public key that is not in canonical form:
// 32 bytes, the top bit clear and the value below 2^255 - 19 (RFC 7748
// lets a receiver mask the bit; the kit refuses instead, so one key has
// one encoding in every commit, transcript and frame).
func CheckX25519(b []byte) error {
	if len(b) != 32 {
		return malformed("an X25519 public key is 32 bytes")
	}
	var v [32]byte
	copy(v[:], b)
	if v[31]&0x80 != 0 || !belowP(v) {
		return malformed("an X25519 public key not in canonical form")
	}
	return nil
}
