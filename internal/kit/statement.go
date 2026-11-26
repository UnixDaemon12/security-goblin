package kit

// Statements are the frames a signed request carries as its body, or a
// signed response attaches (3.5, 3.10, 6.4 to 6.6). Their timestamps are
// informational: freshness comes from the request or response that
// carries them (6.1). Every parser is strict: exactly the frame its
// builder writes.

var errPairIDLen = malformed("a pair ID is 16 bytes")

// Rotation is a rotation statement (6.5): frame("homelab/1 rotate v1",
// pair ID, role, new epoch for that role, audience, old key ID, new public
// key, timestamp), signed by the old key and by the new key.
type Rotation struct {
	Pair     PairID
	Role     string // RoleConsumer or RoleProvider
	Epoch    uint64 // the role's new epoch: 2 or more
	Audience KeyID  // the peer's key ID at signing time
	Old      KeyID
	New      PublicKey
	Time     uint64
}

// Frame is the statement's frame, after checking its fields.
func (r *Rotation) Frame() ([]byte, error) {
	if r.Role != RoleConsumer && r.Role != RoleProvider {
		return nil, malformed("a role is consumer or provider")
	}
	if r.Epoch < 2 {
		return nil, malformed("a rotation's new epoch is 2 or more")
	}
	if _, err := ParsePublicKey(r.New[:]); err != nil {
		return nil, err
	}
	if r.New.ID().Equal(r.Old) {
		return nil, malformed("a rotation names the same key twice")
	}
	ep, err := Num(r.Epoch)
	if err != nil {
		return nil, err
	}
	ts, err := Num(r.Time)
	if err != nil {
		return nil, err
	}
	return Frame(LabelRotate, r.Pair[:], []byte(r.Role), ep, r.Audience[:], r.Old[:], r.New[:], ts)
}

// ParseRotation reads a rotation statement strictly.
func ParseRotation(b []byte) (Rotation, error) {
	var r Rotation
	f, err := ParseFrame(b, LabelRotate)
	if err != nil {
		return r, err
	}
	if len(f[0]) != 16 || len(f[3]) != 16 || len(f[4]) != 16 || len(f[5]) != 32 {
		return r, malformed("a rotation field has the wrong length")
	}
	copy(r.Pair[:], f[0])
	r.Role = string(f[1])
	if r.Epoch, err = ParseNum(f[2]); err != nil {
		return r, err
	}
	copy(r.Audience[:], f[3])
	copy(r.Old[:], f[4])
	copy(r.New[:], f[5])
	if r.Time, err = ParseNum(f[6]); err != nil {
		return r, err
	}
	if _, err := r.Frame(); err != nil {
		return Rotation{}, err
	}
	return r, nil
}

// SignRotation signs r with the old and the new key and gives
// frame("homelab/1 attached v1", statement, signature by the old key,
// signature by the new key): what a provider attaches to its responses
// (6.3, field 14) and what a consumer's rotate request carries as its
// body. Old and New are set from the keys.
func SignRotation(old, next Identity, r Rotation) ([]byte, error) {
	r.Old, r.New = old.ID(), next.Public()
	st, err := r.Frame()
	if err != nil {
		return nil, err
	}
	so, err := old.sign(st)
	if err != nil {
		return nil, err
	}
	sn, err := next.sign(st)
	if err != nil {
		return nil, err
	}
	return Frame(LabelAttached, st, so[:], sn[:])
}

// ParseAttached splits an attached frame into the statement and its two
// signatures, without verifying them.
func ParseAttached(b []byte) (statement []byte, sigOld, sigNew [64]byte, err error) {
	f, err := ParseFrame(b, LabelAttached)
	if err != nil {
		return nil, sigOld, sigNew, err
	}
	if len(f[1]) != 64 || len(f[2]) != 64 {
		return nil, sigOld, sigNew, malformed("a signature is 64 bytes")
	}
	if _, err := ParseRotation(f[0]); err != nil {
		return nil, sigOld, sigNew, err
	}
	copy(sigOld[:], f[1])
	copy(sigNew[:], f[2])
	return f[0], sigOld, sigNew, nil
}

// VerifyRotation checks an attached rotation against the key the receiver
// holds for that side: the statement names oldPub's key ID as Old, the old
// key's signature verifies, then the new key's. The caller checks the
// pair, role, epoch (the record's plus 1) and audience (its current or
// previous key for the record), and records a statement that fails (6.5).
func VerifyRotation(attached []byte, oldPub PublicKey) (Rotation, error) {
	st, so, sn, err := ParseAttached(attached)
	if err != nil {
		return Rotation{}, err
	}
	r, err := ParseRotation(st)
	if err != nil {
		return Rotation{}, err
	}
	if !r.Old.Equal(oldPub.ID()) {
		return Rotation{}, mismatch("the rotation names another old key")
	}
	if !verify(oldPub, st, so) {
		return Rotation{}, badSig("the old key's signature does not verify")
	}
	if !verify(r.New, st, sn) {
		return Rotation{}, badSig("the new key's signature does not verify")
	}
	return r, nil
}

// Revoke is a revoke statement (6.6): frame("homelab/1 revoke v1", pair
// ID, audience, timestamp), the body of a signed POST to revoke.
type Revoke struct {
	Pair     PairID
	Audience KeyID
	Time     uint64
}

// Frame is the statement's frame.
func (r *Revoke) Frame() ([]byte, error) {
	ts, err := Num(r.Time)
	if err != nil {
		return nil, err
	}
	return Frame(LabelRevoke, r.Pair[:], r.Audience[:], ts)
}

// ParseRevoke reads a revoke statement strictly.
func ParseRevoke(b []byte) (Revoke, error) {
	var r Revoke
	f, err := ParseFrame(b, LabelRevoke)
	if err != nil {
		return r, err
	}
	if len(f[0]) != 16 || len(f[1]) != 16 {
		return r, malformed("a revoke field has the wrong length")
	}
	copy(r.Pair[:], f[0])
	copy(r.Audience[:], f[1])
	r.Time, err = ParseNum(f[2])
	return r, err
}

// BundleRequest asks for more bundles (6.4): frame("homelab/1 bundles v1",
// pair ID, bundles, timestamp).
type BundleRequest struct {
	Pair    PairID
	Bundles []string
	Time    uint64
}

// Frame is the statement's frame.
func (r *BundleRequest) Frame() ([]byte, error) {
	j, err := JoinBundles(r.Bundles)
	if err != nil {
		return nil, err
	}
	ts, err := Num(r.Time)
	if err != nil {
		return nil, err
	}
	return Frame(LabelBundles, r.Pair[:], []byte(j), ts)
}

// ParseBundleRequest reads a bundles statement strictly.
func ParseBundleRequest(b []byte) (BundleRequest, error) {
	var r BundleRequest
	f, err := ParseFrame(b, LabelBundles)
	if err != nil {
		return r, err
	}
	if len(f[0]) != 16 {
		return r, errPairIDLen
	}
	copy(r.Pair[:], f[0])
	if len(f[1]) > 0 {
		r.Bundles = splitComma(string(f[1]))
	}
	if err := CheckBundles(r.Bundles); err != nil {
		return BundleRequest{}, err
	}
	if r.Time, err = ParseNum(f[2]); err != nil {
		return BundleRequest{}, err
	}
	return r, nil
}

// ReverseDelivery delivers a reverse pair record (3.10):
// frame("homelab/1 reverse v1", forward pair ID, reverse pair ID, bundles
// with versions, timestamp).
type ReverseDelivery struct {
	Forward PairID
	Reverse PairID
	Bundles []BundleVersion
	Time    uint64
}

// Frame is the statement's frame.
func (r *ReverseDelivery) Frame() ([]byte, error) {
	if r.Forward == r.Reverse {
		return nil, malformed("the reverse pair ID equals the forward one")
	}
	j, err := JoinBundleVersions(r.Bundles)
	if err != nil {
		return nil, err
	}
	ts, err := Num(r.Time)
	if err != nil {
		return nil, err
	}
	return Frame(LabelReverse, r.Forward[:], r.Reverse[:], []byte(j), ts)
}

// ParseReverseDelivery reads a reverse statement strictly.
func ParseReverseDelivery(b []byte) (ReverseDelivery, error) {
	var r ReverseDelivery
	f, err := ParseFrame(b, LabelReverse)
	if err != nil {
		return r, err
	}
	if len(f[0]) != 16 || len(f[1]) != 16 {
		return r, errPairIDLen
	}
	copy(r.Forward[:], f[0])
	copy(r.Reverse[:], f[1])
	if r.Bundles, err = ParseBundleVersions(string(f[2])); err != nil {
		return ReverseDelivery{}, err
	}
	if r.Time, err = ParseNum(f[3]); err != nil {
		return ReverseDelivery{}, err
	}
	if _, err := r.Frame(); err != nil {
		return ReverseDelivery{}, err
	}
	return r, nil
}

// TLSChange is the identity endpoint's body (3.5): frame("homelab/1
// tls-identity v1", pair ID, epoch_p, tls value).
type TLSChange struct {
	Pair   PairID
	EpochP uint64
	TLS    TLSIdentity
}

// Frame is the body's frame.
func (t *TLSChange) Frame() ([]byte, error) {
	v, err := t.TLS.field()
	if err != nil {
		return nil, err
	}
	if t.EpochP < 1 {
		return nil, malformed("an epoch is 1 or more")
	}
	ep, err := Num(t.EpochP)
	if err != nil {
		return nil, err
	}
	return Frame(LabelTLSIdentity, t.Pair[:], ep, v)
}

// ParseTLSChange reads the identity body strictly.
func ParseTLSChange(b []byte) (TLSChange, error) {
	var t TLSChange
	f, err := ParseFrame(b, LabelTLSIdentity)
	if err != nil {
		return t, err
	}
	if len(f[0]) != 16 {
		return t, errPairIDLen
	}
	copy(t.Pair[:], f[0])
	if t.EpochP, err = ParseNum(f[1]); err != nil {
		return TLSChange{}, err
	}
	if t.EpochP < 1 {
		return TLSChange{}, malformed("an epoch is 1 or more")
	}
	if t.TLS, err = ParseTLSIdentity(f[2]); err != nil {
		return TLSChange{}, err
	}
	return t, nil
}

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}

// MaxGenerationJump is how far a tool that learns it went backwards moves
// its generation at most (6.7): 2^20 past its own.
const MaxGenerationJump = 1 << 20

// AdoptGeneration is the generation a tool sets after a valid signed
// message from an active, confirmed peer reports reported, higher than its
// own (6.7): reported + 1, but only while that is at most own + 2^20 and
// within the number bound. Otherwise it keeps own, and adopted is false
// (the tool still freezes, and the audit names the reporting key).
func AdoptGeneration(own, reported uint64) (next uint64, adopted bool) {
	if reported <= own || reported >= MaxNumber || reported+1 > own+MaxGenerationJump {
		return own, false
	}
	return reported + 1, true
}
