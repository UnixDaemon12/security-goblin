package kit

import (
	"crypto/hkdf"
	"crypto/sha256"
	"strconv"
	"strings"
)

// SealedContentType is the Content-Type of every signed suite response:
// its body is ciphertext whatever the route returns inside (6.3).
const SealedContentType = "application/octet-stream"

// Buckets are the padded plaintext sizes of a response body (6.3): 1 KiB
// to 1 MiB. Views page anything larger.
var Buckets = []int{1 << 10, 4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20}

// MaxResponseBody is the longest sealed body a consumer reads: the 1 MiB
// bucket plus the 16-byte AES-GCM tag, 1,048,592 bytes. OpenResponse
// refuses a longer one before it hashes or decrypts anything, and a
// reader can stop after MaxResponseBody+1 bytes (13.2).
const MaxResponseBody = 1<<20 + 16

// Reason codes a signed answer carries inside its body: the 14 pairing
// answers a walk can meet (6.2, 6.7). A success carries the empty reason.
// 6.5's signed 200 rotated and 3.9's status words (pending, allowed,
// denied, cancelled) are answers of their own exchanges, not walk reason
// codes, so they are not here.
const (
	ReasonTime        = "time"
	ReasonReplay      = "replay"
	ReasonBusy        = "busy"
	ReasonStarting    = "starting"
	ReasonRotatedAway = "rotated-away"
	ReasonRevoked     = "revoked"
	ReasonFrozen      = "frozen"
	ReasonDormant     = "dormant"
	ReasonReplaced    = "replaced"
	ReasonRePair      = "re-pair"
	ReasonAddress     = "address"
	ReasonEpoch       = "epoch"
	ReasonNoGrant     = "no-grant"
	ReasonBackwards   = "backwards"
)

// pairingAnswers is every reason code above: the pairing answers of 6.2
// and 6.7, which a walk fails with whatever the status. None equals a
// handler code, a reserved reason, a refusal code or a walk reason of the
// homelab/1 vectors (set 2, 3.3); TestPairingAnswerCodes holds the list
// to that.
var pairingAnswers = []string{ReasonRotatedAway, ReasonRevoked, ReasonTime, ReasonStarting, ReasonReplay, ReasonBusy,
	ReasonFrozen, ReasonDormant, ReasonReplaced, ReasonRePair, ReasonAddress, ReasonEpoch, ReasonNoGrant, ReasonBackwards}

// Response is a signed response's frame (6.3), field by field, but the
// request hash, which the consumer computes from its own request, and the
// ciphertext hash, which comes from the body.
type Response struct {
	Signer      KeyID // the provider key ID: the request's audience
	Consumer    KeyID
	Pair        []byte
	EpochC      uint64
	EpochP      uint64
	Generation  uint64 // the provider's generation
	Status      int
	ContentType string
	Time        uint64
	XResp       [32]byte // x_resp_pub
	Attached    []byte   // empty, or frame("homelab/1 attached v1", …) (6.5)
}

func (r *Response) frame(reqHash, ctHash [32]byte) ([]byte, error) {
	if r.Status < 100 || r.Status > 599 {
		return nil, malformed("a status is three digits")
	}
	if r.ContentType != SealedContentType {
		return nil, malformed("a signed response's content type is application/octet-stream")
	}
	if len(r.Pair) != 0 && len(r.Pair) != 16 {
		return nil, malformed("a pair ID is empty or 16 bytes")
	}
	if len(r.Attached) != 0 {
		if _, _, _, err := ParseAttached(r.Attached); err != nil {
			return nil, err
		}
	}
	if err := CheckX25519(r.XResp[:]); err != nil {
		return nil, err
	}
	nums := make([][]byte, 0, 4)
	for _, n := range []uint64{r.EpochC, r.EpochP, r.Generation, r.Time} {
		b, err := Num(n)
		if err != nil {
			return nil, err
		}
		nums = append(nums, b)
	}
	return Frame(LabelResponse, r.Signer[:], r.Consumer[:], reqHash[:], r.Pair, nums[0], nums[1], nums[2],
		[]byte(strconv.Itoa(r.Status)), []byte(r.ContentType), nums[3], r.XResp[:], ctHash[:], r.Attached)
}

// Answer is what the provider puts in a signed response.
type Answer struct {
	Status     int
	Reason     string // empty for a success
	Body       []byte
	Pair       []byte
	EpochC     uint64
	EpochP     uint64
	Generation uint64
	Time       uint64
	Attached   []byte
}

// SealResponse answers a request that passed checks 2 to 4 (6.3): a fresh
// x_resp from the CSPRNG for this response alone, the body framed with its
// reason, padded to its bucket and encrypted under HKDF(X25519(x_resp,
// x_req), salt = request hash), then the frame signed over the
// ciphertext's hash. The identity must be the request's audience. It
// returns the Homelab-Response header value and the body; the
// Content-Type is SealedContentType.
func SealResponse(id Identity, req *Request, a Answer) (header string, body []byte, err error) {
	x := NewEphemeral()
	defer x.Erase()
	return sealResponse(id, req, a, x, nil)
}

// sealResponse is SealResponse with a given x_resp; pad, when set, fills
// the padding (only the vectors' bad-padding case sets it).
func sealResponse(id Identity, req *Request, a Answer, x Ephemeral, pad []byte) (string, []byte, error) {
	if !id.ID().Equal(req.Audience) {
		return "", nil, mismatch("the response key is not the request's audience")
	}
	reqHash, err := req.Hash()
	if err != nil {
		return "", nil, err
	}
	if !reasonCode(a.Reason) {
		return "", nil, malformed("a reason code is empty or [a-z0-9-]{1,32}")
	}
	inner := mustFrame(LabelResponseBody, []byte(a.Reason), a.Body)
	size := 0
	for _, b := range Buckets {
		if len(inner) <= b {
			size = b
			break
		}
	}
	if size == 0 {
		return "", nil, malformed("a response body over 1 MiB: page it")
	}
	plain := make([]byte, size)
	defer clear(plain)
	copy(plain, inner)
	if pad != nil {
		copy(plain[len(inner):], pad)
	}
	shared, err := x.shared(req.XReq)
	if err != nil {
		return "", nil, err
	}
	key, err := responseKey(shared, reqHash)
	clear(shared)
	if err != nil {
		return "", nil, err
	}
	ct := aeadZeroNonce(key).Seal(nil, make([]byte, 12), plain, reqHash[:])
	clear(key[:])
	r := Response{Signer: id.ID(), Consumer: req.Consumer, Pair: a.Pair, EpochC: a.EpochC, EpochP: a.EpochP,
		Generation: a.Generation, Status: a.Status, ContentType: SealedContentType, Time: a.Time, XResp: x.Public(), Attached: a.Attached}
	f, err := r.frame(reqHash, sha256.Sum256(ct))
	if err != nil {
		return "", nil, err
	}
	sig, err := id.sign(f)
	if err != nil {
		return "", nil, err
	}
	return r.header(sig), ct, nil
}

func responseKey(shared []byte, reqHash [32]byte) ([32]byte, error) {
	var key [32]byte
	k, err := hkdf.Key(sha256.New, shared, reqHash[:], infoResponse, 32)
	if err != nil {
		return key, malformed("HKDF")
	}
	copy(key[:], k)
	clear(k)
	return key, nil
}

func (r *Response) header(sig [64]byte) string {
	n := func(v uint64) string { b, _ := Num(v); return string(b) }
	return strings.Join([]string{B64(r.Signer[:]), B64(r.Consumer[:]), B64(r.Pair), n(r.EpochC), n(r.EpochP),
		n(r.Generation), n(r.Time), B64(r.XResp[:]), B64(r.Attached), B64(sig[:])}, ".")
}

// Opened is a verified, decrypted response.
type Opened struct {
	Response
	Reason string
	Body   []byte
}

// OpenResponse is the consumer's checks 2 and 3 of 6.3, in order, for a
// response to req (whose x_req is xreq). First, before any hashing, the
// body is at most MaxResponseBody bytes and the content type is exactly
// SealedContentType (13.2). Then the signer is exactly signer (the
// request's audience, or its new key from a verified rotation statement
// for this record) and the response names this consumer; the signature
// over the frame, which binds the request hash and the ciphertext's hash;
// decryption; then the bucket size and the padding. Check 1 (a request
// waiting on this hash) and check 4 (pair ID, epochs, generation) are the
// caller's, on the fields returned.
func OpenResponse(signer PublicKey, req *Request, xreq Ephemeral, header string, status int, contentType string, body []byte) (Opened, error) {
	return openResponse(signer, req, xreq, header, status, contentType, body, sha256.Sum256)
}

// openResponse is OpenResponse with the ciphertext's hash function given,
// so a test can count the hashes.
func openResponse(signer PublicKey, req *Request, xreq Ephemeral, header string, status int, contentType string, body []byte,
	sum func([]byte) [32]byte) (Opened, error) {
	var o Opened
	if len(body) > MaxResponseBody {
		return o, malformed("a response body is longer than 1 MiB + 16 bytes")
	}
	if contentType != SealedContentType {
		return o, malformed("a signed response's content type is application/octet-stream")
	}
	r, sig, err := parseResponseHeader(header)
	if err != nil {
		return o, err
	}
	r.Status, r.ContentType = status, contentType
	if !r.Signer.Equal(signer.ID()) {
		return o, mismatch("another key signed the response")
	}
	if !r.Consumer.Equal(req.Consumer) {
		return o, mismatch("the response names another consumer")
	}
	reqHash, err := req.Hash()
	if err != nil {
		return o, err
	}
	f, err := r.frame(reqHash, sum(body))
	if err != nil {
		return o, err
	}
	if !verify(signer, f, sig) {
		return o, badSig("the response signature does not verify")
	}
	shared, err := xreq.shared(r.XResp)
	if err != nil {
		return o, err
	}
	key, err := responseKey(shared, reqHash)
	clear(shared)
	if err != nil {
		return o, err
	}
	plain, err := aeadZeroNonce(key).Open(nil, make([]byte, 12), body, reqHash[:])
	clear(key[:])
	if err != nil {
		return o, badSig("the response does not decrypt")
	}
	bucket := false
	for _, b := range Buckets {
		bucket = bucket || len(plain) == b
	}
	if !bucket {
		return o, malformed("a response body is not one bucket long")
	}
	inner, err := parsePadded(plain, LabelResponseBody)
	if err != nil {
		return o, err
	}
	if !reasonCode(string(inner[0])) {
		return o, malformed("a reason code is empty or [a-z0-9-]{1,32}")
	}
	o.Response, o.Reason, o.Body = r, string(inner[0]), inner[1]
	return o, nil
}

// reasonCode reports whether s is empty or shaped like the reason codes.
func reasonCode(s string) bool { return s == "" || bundleName(s) }

func parseResponseHeader(h string) (Response, [64]byte, error) {
	var r Response
	var sig [64]byte
	f := strings.Split(h, ".")
	if len(f) != 10 {
		return r, sig, malformed("the response header has the wrong field count")
	}
	if err := parseB64Into(r.Signer[:], f[0]); err != nil {
		return r, sig, err
	}
	if err := parseB64Into(r.Consumer[:], f[1]); err != nil {
		return r, sig, err
	}
	if f[2] != "" {
		r.Pair = make([]byte, 16)
		if err := parseB64Into(r.Pair, f[2]); err != nil {
			return r, sig, err
		}
	}
	var err error
	for _, p := range []struct {
		dst *uint64
		s   string
	}{{&r.EpochC, f[3]}, {&r.EpochP, f[4]}, {&r.Generation, f[5]}, {&r.Time, f[6]}} {
		if *p.dst, err = ParseNum([]byte(p.s)); err != nil {
			return r, sig, err
		}
	}
	if err := parseB64Into(r.XResp[:], f[7]); err != nil {
		return r, sig, err
	}
	if f[8] != "" {
		if r.Attached, err = ParseB64(f[8]); err != nil {
			return r, sig, err
		}
		if _, _, _, err := ParseAttached(r.Attached); err != nil {
			return r, sig, err
		}
	}
	if err := parseB64Into(sig[:], f[9]); err != nil {
		return r, sig, err
	}
	if err := CheckX25519(r.XResp[:]); err != nil {
		return r, sig, err
	}
	return r, sig, nil
}
