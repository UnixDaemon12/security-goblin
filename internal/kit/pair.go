package kit

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
)

// Sizes of the pairing messages (3.1 to 3.4).
const (
	SidLen       = 16   // sid
	PairNonceLen = 32   // n_c, n_p
	BoxPlainLen  = 1024 // a box's padded plaintext
	BoxLen       = BoxPlainLen + 16
)

// hkdfRefused is the panic for an HKDF call on fixed-size inputs, which
// cannot fail.
const hkdfRefused = "kit: HKDF refused a fixed-size input"

// errNoSchedule is the error of every use of the zero or an erased
// Schedule.
var errNoSchedule = malformed("no key schedule")

// Roles, as pair-pop and rotate statements name them.
const (
	RoleConsumer = "consumer"
	RoleProvider = "provider"
)

// Opening is what the consumer keeps secret between start and finish
// (3.2): its ephemeral key e_c and its nonce n_c, bound by the commit it
// sends and revealed only in finish. It prints as "kit.Opening" for every
// fmt verb and in log/slog, two pointers deep.
type Opening struct{ key **openingState }

// openingState is what an Opening holds.
type openingState struct {
	eph   Ephemeral
	nonce [PairNonceLen]byte
}

// String gives "kit.Opening".
func (Opening) String() string { return "kit.Opening" }

// GoString gives "kit.Opening".
func (o Opening) GoString() string { return o.String() }

// Format gives "kit.Opening" for every verb and flag.
func (o Opening) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, o.String()) }

// LogValue gives "kit.Opening" in log/slog.
func (o Opening) LogValue() slog.Value { return slog.StringValue(o.String()) }

// NewOpening draws a fresh e_c and n_c. A retried start uses a new Opening
// (3.2).
func NewOpening() Opening {
	var n [PairNonceLen]byte
	_, _ = rand.Read(n[:]) // never fails: crypto/rand crashes the program instead
	st := &openingState{eph: NewEphemeral(), nonce: n}
	return Opening{&st}
}

func openingFrom(priv []byte, nonce [32]byte) (Opening, error) {
	e, err := ephemeralFrom(priv)
	if err != nil {
		return Opening{}, err
	}
	st := &openingState{eph: e, nonce: nonce}
	return Opening{&st}, nil
}

func (o Opening) state() *openingState {
	if o.key == nil || *o.key == nil {
		return nil
	}
	return *o.key
}

// Ephemeral is e_c, for the key schedule.
func (o Opening) Ephemeral() Ephemeral {
	if st := o.state(); st != nil {
		return st.eph
	}
	return Ephemeral{}
}

// Commit is SHA-256(frame("homelab/1 pair v1 commit", e_c_pub, n_c)).
func (o Opening) Commit() [32]byte {
	st := o.state()
	if st == nil {
		return [32]byte{}
	}
	return Commit(st.eph.Public(), st.nonce)
}

// Reveal gives e_c_pub and n_c for finish.
func (o Opening) Reveal() (eCPub, nC [32]byte) {
	if st := o.state(); st != nil {
		return st.eph.Public(), st.nonce
	}
	return
}

// Erase drops e_c's private half and n_c in every copy.
func (o Opening) Erase() {
	if st := o.state(); st != nil {
		st.eph.Erase()
		clear(st.nonce[:])
		*o.key = nil
	}
}

// Commit is SHA-256(frame("homelab/1 pair v1 commit", e_c_pub, n_c)) (3.2).
func Commit(eCPub, nC [32]byte) [32]byte {
	return sha256.Sum256(mustFrame(LabelCommit, eCPub[:], nC[:]))
}

// CheckCommit is finish's check 2: the revealed e_c_pub and n_c open the
// commit start carried. Constant time.
func CheckCommit(commit, eCPub, nC [32]byte) error {
	want := Commit(eCPub, nC)
	if subtle.ConstantTimeCompare(want[:], commit[:]) != 1 {
		return badSig("the reveal does not open the commit")
	}
	return nil
}

// Gate is HMAC-SHA-256(K_gate, frame("homelab/1 pair v1 gate", "1",
// commit, authority, bundles)), with K_gate = HKDF-SHA-256(code bytes, no
// salt, "homelab/1 pair v1 gate", 32) (3.2). The authority must be
// normalised and the bundles well formed.
func Gate(code Code, commit [32]byte, authority string, bundles []string) ([32]byte, error) {
	var out [32]byte
	if err := CheckAuthority(authority); err != nil {
		return out, err
	}
	joined, err := JoinBundles(bundles)
	if err != nil {
		return out, err
	}
	raw := code.bytes()
	if raw == nil {
		return out, malformed("no code")
	}
	gateHMAC(&out, raw, commit, authority, joined)
	return out, nil
}

func gateHMAC(out *[32]byte, code []byte, commit [32]byte, authority, bundles string) {
	k, err := hkdf.Key(sha256.New, code, nil, infoGate, 32)
	if err != nil {
		panic(hkdfRefused)
	}
	defer clear(k)
	m := hmac.New(sha256.New, k)
	m.Write(mustFrame(LabelGate, []byte("1"), commit[:], []byte(authority), []byte(bundles)))
	m.Sum(out[:0])
}

// decoyCode is the random per-process key the gate is computed under when
// no window is open (3.2, check 2). It is never shown and never erased.
var decoyCode = NewCode()

// CheckGate is start's check 2: gate verifies against the code, in
// constant time. It does the same work whatever the outcome: with the
// zero or an erased Code (no window open) it computes the HMAC under
// decoyCode, and fails (4.2). The authority and bundles are shape-checked
// by DecodeStart before.
func CheckGate(code Code, gate, commit [32]byte, authority string, bundles []string) error {
	raw := code.bytes()
	if raw == nil {
		raw = decoyCode.bytes()
	}
	joined, err := JoinBundles(bundles)
	var want [32]byte
	gateHMAC(&want, raw, commit, authority, joined)
	if !hmac.Equal(want[:], gate[:]) || err != nil || code.bytes() == nil {
		return badSig("the gate does not verify")
	}
	return nil
}

// Transcript is a transcript hash, T0 to T6 (3.1).
type Transcript [32]byte

// T0 is SHA-256(frame("homelab/1 pair v1 transcript")).
func T0() Transcript { return Transcript(sha256.Sum256(mustFrame(LabelTranscript))) }

func (t Transcript) step(label string, fields ...[]byte) Transcript {
	h := sha256.New()
	h.Write(t[:])
	h.Write(mustFrame(label, fields...))
	var out Transcript
	h.Sum(out[:0])
	return out
}

// StartTranscript is T1 = step("start", "1", commit, authority, bundles,
// gate) on T0.
func StartTranscript(commit [32]byte, authority string, bundles []string, gate [32]byte) (Transcript, error) {
	if err := CheckAuthority(authority); err != nil {
		return Transcript{}, err
	}
	joined, err := JoinBundles(bundles)
	if err != nil {
		return Transcript{}, err
	}
	return T0().step(stepStart, []byte("1"), commit[:], []byte(authority), []byte(joined), gate[:]), nil
}

// StartReply is T2 = step("start-reply", sid, e_p_pub, n_p) on T1.
func (t Transcript) StartReply(sid [SidLen]byte, ePPub, nP [32]byte) Transcript {
	return t.step(stepStartReply, sid[:], ePPub[:], nP[:])
}

// Reveal is T3 = step("reveal", sid, e_c_pub, n_c) on T2.
func (t Transcript) Reveal(sid [SidLen]byte, eCPub, nC [32]byte) Transcript {
	return t.step(stepReveal, sid[:], eCPub[:], nC[:])
}

// BoxC is T4 = step("box-c", box_c) on T3.
func (t Transcript) BoxC(box []byte) Transcript { return t.step(stepBoxC, box) }

// TagC is T5 = step("tag-c", tag_c) on T4.
func (t Transcript) TagC(tag [32]byte) Transcript { return t.step(stepTagC, tag[:]) }

// BoxP is T6 = step("box-p", box_p) on T5.
func (t Transcript) BoxP(box []byte) Transcript { return t.step(stepBoxP, box) }

// Schedule is the pairing key schedule of 3.3: the four 32-byte keys and
// the 9 bytes of sas, from PRK = HKDF-Extract(salt = T3, IKM =
// X25519(own, peer) ‖ code bytes). It prints as "kit.Schedule" for every
// fmt verb and in log/slog, two pointers deep.
type Schedule struct{ key **scheduleState }

// scheduleState is what a Schedule holds.
type scheduleState struct {
	c2pEnc, c2pConfirm, p2cEnc, p2cConfirm [32]byte
	sas                                    [9]byte
}

// String gives "kit.Schedule".
func (Schedule) String() string { return "kit.Schedule" }

// GoString gives "kit.Schedule".
func (s Schedule) GoString() string { return s.String() }

// Format gives "kit.Schedule" for every verb and flag.
func (s Schedule) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// LogValue gives "kit.Schedule" in log/slog.
func (s Schedule) LogValue() slog.Value { return slog.StringValue(s.String()) }

// DeriveSchedule computes the key schedule from this side's ephemeral key
// (e_c on the consumer, e_p on the provider), the peer's public key, the
// code and T3. An all-zero X25519 output aborts.
func DeriveSchedule(own Ephemeral, peer [32]byte, code Code, t3 Transcript) (Schedule, error) {
	raw := code.bytes()
	if raw == nil {
		return Schedule{}, malformed("no code")
	}
	shared, err := own.shared(peer)
	if err != nil {
		return Schedule{}, err
	}
	ikm := append(shared, raw...)
	defer clear(ikm)
	prk, err := hkdf.Extract(sha256.New, ikm, t3[:])
	if err != nil {
		panic(hkdfRefused)
	}
	defer clear(prk)
	st := &scheduleState{}
	for _, k := range []struct {
		dst  []byte
		info string
	}{
		{st.c2pEnc[:], infoC2PEnc}, {st.c2pConfirm[:], infoC2PConfirm},
		{st.p2cEnc[:], infoP2CEnc}, {st.p2cConfirm[:], infoP2CConfirm}, {st.sas[:], infoSAS},
	} {
		b, err := hkdf.Expand(sha256.New, prk, k.info, len(k.dst))
		if err != nil {
			panic(hkdfRefused)
		}
		copy(k.dst, b)
		clear(b)
	}
	return Schedule{&st}, nil
}

func (s Schedule) state() *scheduleState {
	if s.key == nil || *s.key == nil {
		return nil
	}
	return *s.key
}

// Erase clears every key and sas in every copy.
func (s Schedule) Erase() {
	if st := s.state(); st != nil {
		*st = scheduleState{}
		*s.key = nil
	}
}

// Words gives the check words (3.6): the consumer's screen shows consumer
// and asks for provider; the provider's screen the other way round.
func (s Schedule) Words() (consumer, provider [3]string, err error) {
	st := s.state()
	if st == nil {
		return consumer, provider, errNoSchedule
	}
	w := wordsOf(st.sas)
	return [3]string{w[0], w[1], w[2]}, [3]string{w[3], w[4], w[5]}, nil
}

// Box is a box's content (3.4): the sender's self-declared name, software
// and version, its identity public key, its TLS identity and its proof of
// possession.
type Box struct {
	Name     string
	Software string
	Version  string
	Identity PublicKey
	TLS      TLSIdentity
	Pop      [64]byte
}

func popFrame(role string, t Transcript, b *Box) ([]byte, error) {
	tls, err := b.TLS.field()
	if err != nil {
		return nil, err
	}
	return Frame(LabelPop, []byte(role), t[:], []byte(b.Name), []byte(b.Software), []byte(b.Version), b.Identity[:], tls)
}

func (b *Box) check() error {
	if err := checkText(b.Name, MaxName); err != nil {
		return err
	}
	if err := checkText(b.Software, MaxSoftware); err != nil {
		return err
	}
	if err := checkText(b.Version, MaxSoftware); err != nil {
		return err
	}
	_, err := ParsePublicKey(b.Identity[:])
	return err
}

// SealBoxC builds box_c on the consumer: pop_c by id over T3 and the
// fields, then AES-256-GCM under k_c2p_enc with T3 as additional data.
func (s Schedule) SealBoxC(t3 Transcript, id Identity, name, software, version string, tls TLSIdentity) ([]byte, error) {
	st := s.state()
	if st == nil {
		return nil, errNoSchedule
	}
	return sealBox(st.c2pEnc, t3, LabelBoxC, RoleConsumer, id, Box{Name: name, Software: software, Version: version, TLS: tls})
}

// SealBoxP builds box_p on the provider, over T5 under k_p2c_enc.
func (s Schedule) SealBoxP(t5 Transcript, id Identity, name, software, version string, tls TLSIdentity) ([]byte, error) {
	st := s.state()
	if st == nil {
		return nil, errNoSchedule
	}
	return sealBox(st.p2cEnc, t5, LabelBoxP, RoleProvider, id, Box{Name: name, Software: software, Version: version, TLS: tls})
}

// OpenBoxC is finish's checks 4 and 5 on the provider: box_c decrypts, its
// padding is all zero, its fields are well formed and pop_c verifies.
func (s Schedule) OpenBoxC(t3 Transcript, box []byte) (Box, error) {
	st := s.state()
	if st == nil {
		return Box{}, errNoSchedule
	}
	return openBox(st.c2pEnc, t3, LabelBoxC, RoleConsumer, box)
}

// OpenBoxP is the consumer's check of box_p and pop_p, over T5.
func (s Schedule) OpenBoxP(t5 Transcript, box []byte) (Box, error) {
	st := s.state()
	if st == nil {
		return Box{}, errNoSchedule
	}
	return openBox(st.p2cEnc, t5, LabelBoxP, RoleProvider, box)
}

// sealBox fills b's identity and proof from id and seals it; b brings the
// name, software, version and TLS identity.
func sealBox(key [32]byte, t Transcript, label, role string, id Identity, b Box) ([]byte, error) {
	b.Identity = id.Public()
	if err := b.check(); err != nil {
		return nil, err
	}
	pf, err := popFrame(role, t, &b)
	if err != nil {
		return nil, err
	}
	if b.Pop, err = id.sign(pf); err != nil {
		return nil, err
	}
	tf, _ := b.TLS.field()
	plain := make([]byte, BoxPlainLen)
	defer clear(plain)
	copy(plain, mustFrame(label, []byte(b.Name), []byte(b.Software), []byte(b.Version), b.Identity[:], tf, b.Pop[:]))
	return aeadZeroNonce(key).Seal(nil, make([]byte, 12), plain, t[:]), nil
}

func openBox(key [32]byte, t Transcript, label, role string, box []byte) (Box, error) {
	if len(box) != BoxLen {
		return Box{}, malformed("a box is 1040 bytes")
	}
	plain, err := aeadZeroNonce(key).Open(nil, make([]byte, 12), box, t[:])
	if err != nil {
		return Box{}, badSig("the box does not decrypt")
	}
	defer clear(plain)
	f, err := parsePadded(plain, label)
	if err != nil {
		return Box{}, err
	}
	b := Box{Name: string(f[0]), Software: string(f[1]), Version: string(f[2])}
	if len(f[3]) != 32 || len(f[5]) != 64 {
		return Box{}, malformed("a box's key or proof has the wrong length")
	}
	copy(b.Identity[:], f[3])
	copy(b.Pop[:], f[5])
	if b.TLS, err = ParseTLSIdentity(f[4]); err != nil {
		return Box{}, err
	}
	if err := b.check(); err != nil {
		return Box{}, err
	}
	pf, err := popFrame(role, t, &b)
	if err != nil {
		return Box{}, err
	}
	if !verify(b.Identity, pf, b.Pop) {
		return Box{}, badSig("the proof of possession does not verify")
	}
	return b, nil
}

// aeadZeroNonce is AES-256-GCM for a key that encrypts exactly one
// message, with the all-zero 96-bit nonce (3.1, 6.3). Never for a key that
// seals more than once (6.7).
func aeadZeroNonce(key [32]byte) cipher.AEAD {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic("kit: AES refused a 32-byte key")
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		panic("kit: GCM refused an AES block")
	}
	return a
}

// TagC is tag_c = HMAC(k_c2p_confirm, T4).
func (s Schedule) TagC(t4 Transcript) [32]byte {
	st := s.state()
	if st == nil {
		return [32]byte{}
	}
	return mac(st.c2pConfirm, t4)
}

// TagP is tag_p = HMAC(k_p2c_confirm, T6).
func (s Schedule) TagP(t6 Transcript) [32]byte {
	st := s.state()
	if st == nil {
		return [32]byte{}
	}
	return mac(st.p2cConfirm, t6)
}

// CheckTagC is finish's check 3, in constant time.
func (s Schedule) CheckTagC(t4 Transcript, tag [32]byte) error {
	return checkTag(s.state(), func(st *scheduleState) [32]byte { return mac(st.c2pConfirm, t4) }, tag)
}

// CheckTagP is the consumer's check of tag_p, in constant time.
func (s Schedule) CheckTagP(t6 Transcript, tag [32]byte) error {
	return checkTag(s.state(), func(st *scheduleState) [32]byte { return mac(st.p2cConfirm, t6) }, tag)
}

func checkTag(st *scheduleState, want func(*scheduleState) [32]byte, tag [32]byte) error {
	if st == nil {
		return errNoSchedule
	}
	w := want(st)
	if !hmac.Equal(w[:], tag[:]) {
		return badSig("the confirmation tag does not verify")
	}
	return nil
}

func mac(key [32]byte, t Transcript) [32]byte {
	m := hmac.New(sha256.New, key[:])
	m.Write(t[:])
	var out [32]byte
	m.Sum(out[:0])
	return out
}
