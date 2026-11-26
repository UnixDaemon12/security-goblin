package kit

import (
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"time"
)

// The suite headers (6.2, section 11): hyphens only, one each. Every
// binary field in them is canonical base64url, every number a number
// field, and the fields are separated by ".".
const (
	RequestHeader  = "Homelab-Request"
	ResponseHeader = "Homelab-Response"
)

// The request window and the start-up floor (6.2, checks 5 and 6).
const (
	MaxAhead     = 60 * time.Second
	MaxBehind    = 5 * time.Minute
	StartupFloor = 60 * time.Second
)

// Request is a signed request's frame (6.2), field by field. Pair is
// empty while pending (status), and then both epochs and both
// generations are 0; otherwise Pair is 16 bytes and both epochs at least
// 1.
type Request struct {
	Audience       KeyID // the provider key ID it addresses
	Consumer       KeyID // the signer's key ID
	Pair           []byte
	EpochC         uint64
	EpochP         uint64
	Method         string // GET or POST
	Path           string // the canonical path
	Query          string // the canonical query, without "?"
	Time           uint64 // Unix seconds
	Nonce          [16]byte
	BodyHash       [32]byte // SHA-256 of the exact body bytes
	XReq           [32]byte // x_req_pub
	Generation     uint64   // the consumer's generation
	SeenGeneration uint64   // the highest provider generation seen for this pair
}

// Frame is the signed frame, after checking every field's form.
func (r *Request) Frame() ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	nums := make([][]byte, 0, 5)
	for _, n := range []uint64{r.EpochC, r.EpochP, r.Time, r.Generation, r.SeenGeneration} {
		b, err := Num(n)
		if err != nil {
			return nil, err
		}
		nums = append(nums, b)
	}
	return Frame(LabelRequest, r.Audience[:], r.Consumer[:], r.Pair, nums[0], nums[1], []byte(r.Method),
		[]byte(r.Path), []byte(r.Query), nums[2], r.Nonce[:], r.BodyHash[:], r.XReq[:], nums[3], nums[4])
}

// Hash is the request hash: SHA-256 of the signed frame (6.3).
func (r *Request) Hash() ([32]byte, error) {
	f, err := r.Frame()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(f), nil
}

func (r *Request) check() error {
	if r.Method != "GET" && r.Method != "POST" {
		return malformed("a suite method is GET or POST")
	}
	target := r.Path
	if r.Query != "" {
		target += "?" + r.Query
	}
	if p, q, err := CanonicalTarget(target); err != nil || p != r.Path || q != r.Query {
		return malformed("the path and query are not canonical")
	}
	if err := checkPairEpochs(r.Pair, r.EpochC, r.EpochP); err != nil {
		return err
	}
	if len(r.Pair) == 0 && (r.Generation != 0 || r.SeenGeneration != 0) {
		return malformed("a pending request carries generation 0")
	}
	return CheckX25519(r.XReq[:])
}

func checkPairEpochs(pair []byte, ec, ep uint64) error {
	switch {
	case len(pair) == 0 && ec == 0 && ep == 0:
		return nil
	case len(pair) == 16 && ec >= 1 && ep >= 1:
		return nil
	}
	return malformed("a pair ID is empty with epochs 0, or 16 bytes with epochs from 1")
}

// SignRequest signs r with the consumer's identity: it sets Consumer to
// the identity's key ID, XReq to xreq's public half and a fresh random
// Nonce, and returns the Homelab-Request header value and the request
// hash the response must be bound to. The caller sets the rest, Time
// included, and BodyHash with BodyHash(body).
func SignRequest(id Identity, xreq Ephemeral, r Request) (header string, hash [32]byte, err error) {
	_, _ = rand.Read(r.Nonce[:]) // never fails: crypto/rand crashes the program instead
	return signRequest(id, xreq, r)
}

func signRequest(id Identity, xreq Ephemeral, r Request) (string, [32]byte, error) {
	r.Consumer = id.ID()
	r.XReq = xreq.Public()
	f, err := r.Frame()
	if err != nil {
		return "", [32]byte{}, err
	}
	sig, err := id.sign(f)
	if err != nil {
		return "", [32]byte{}, err
	}
	return r.header(sig), sha256.Sum256(f), nil
}

// BodyHash is SHA-256 of the exact body bytes; of the empty string when
// there is no body.
func BodyHash(body []byte) [32]byte { return sha256.Sum256(body) }

func (r *Request) header(sig [64]byte) string {
	n := func(v uint64) string { b, _ := Num(v); return string(b) }
	return strings.Join([]string{B64(r.Audience[:]), B64(r.Consumer[:]), B64(r.Pair), n(r.EpochC), n(r.EpochP),
		n(r.Time), B64(r.Nonce[:]), B64(r.XReq[:]), n(r.Generation), n(r.SeenGeneration), B64(sig[:])}, ".")
}

// Incoming is a request as the provider read it: its frame's fields and
// the signature, not yet verified.
type Incoming struct {
	Request
	Sig [64]byte
}

// ReadRequest builds the request the provider must verify from the
// Homelab-Request header value, the method, the canonical target (the
// request target minus the base path) and the exact body bytes. A header
// or target in any form but the canonical one is malformed: the suite
// guard's unsigned 401.
func ReadRequest(header, method, target string, body []byte) (Incoming, error) {
	var in Incoming
	f := strings.Split(header, ".")
	if len(f) != 11 {
		return in, malformed("the request header has the wrong field count")
	}
	r := &in.Request
	if err := parseB64Into(r.Audience[:], f[0]); err != nil {
		return in, err
	}
	if err := parseB64Into(r.Consumer[:], f[1]); err != nil {
		return in, err
	}
	if f[2] != "" {
		r.Pair = make([]byte, 16)
		if err := parseB64Into(r.Pair, f[2]); err != nil {
			return in, err
		}
	}
	var err error
	for _, p := range []struct {
		dst *uint64
		s   string
	}{{&r.EpochC, f[3]}, {&r.EpochP, f[4]}, {&r.Time, f[5]}, {&r.Generation, f[8]}, {&r.SeenGeneration, f[9]}} {
		if *p.dst, err = ParseNum([]byte(p.s)); err != nil {
			return in, err
		}
	}
	if err := parseB64Into(r.Nonce[:], f[6]); err != nil {
		return in, err
	}
	if err := parseB64Into(r.XReq[:], f[7]); err != nil {
		return in, err
	}
	if err := parseB64Into(in.Sig[:], f[10]); err != nil {
		return in, err
	}
	r.Method = method
	if r.Path, r.Query, err = CanonicalTarget(target); err != nil {
		return in, err
	}
	r.BodyHash = BodyHash(body)
	if err := r.check(); err != nil {
		return in, err
	}
	return in, nil
}

// Verify is check 2's signature: pub's key ID is the request's Consumer,
// and the signature verifies over the frame.
func (in *Incoming) Verify(pub PublicKey) error {
	if !pub.ID().Equal(in.Consumer) {
		return mismatch("the request names another key")
	}
	f, err := in.Frame()
	if err != nil {
		return err
	}
	if !verify(pub, f, in.Sig) {
		return badSig("the request signature does not verify")
	}
	return nil
}

// TimeOK is check 5: the timestamp is at most 60 s ahead of now and at
// most 5 minutes behind it, both ends included. Otherwise the answer is a
// signed 401 time.
func TimeOK(ts uint64, now time.Time) bool {
	n := now.Unix()
	if n < 0 || ts > MaxNumber {
		return false
	}
	t := int64(ts)
	return t <= n+int64(MaxAhead/time.Second) && t >= n-int64(MaxBehind/time.Second)
}

// BeforeFloor is check 6: a timestamp at or before process start + 60 s
// gets a signed 503 starting, for the life of the process.
func BeforeFloor(ts uint64, processStart time.Time) bool {
	return int64(ts) <= processStart.Unix()+int64(StartupFloor/time.Second)
}

// suitePrefix is where every canonical suite path starts (6.2).
const suitePrefix = "/api/suite/v1/"

// CanonicalTarget checks a request target, after the base path is
// removed, against 6.2's canonical rules and splits it into path and
// query:
//   - the path begins with /api/suite/v1/, has no empty, . or .. segment
//     and no trailing slash;
//   - unreserved characters (A-Z a-z 0-9 - . _ ~) appear literally and
//     every other byte as %XX with uppercase hex; an escaped unreserved
//     character is refused, and so are %2F, %5C and %00;
//   - the query, after "?", is key=value pairs joined by &, keys non-empty,
//     unique and sorted bytewise as written, the same escaping, no "+";
//     an empty query has no "?". The path's refusals apply to the query
//     too.
//
// An absolute-form target, a fragment or any other form is malformed: the
// suite guard's unsigned 401.
func CanonicalTarget(target string) (path, query string, err error) {
	path, query, hasQ := strings.Cut(target, "?")
	if !strings.HasPrefix(path, suitePrefix) {
		return "", "", malformed("the path does not start with /api/suite/v1/")
	}
	for _, seg := range strings.Split(path[1:], "/") {
		if seg == "" || seg == "." || seg == ".." || !canonicalPart(seg) {
			return "", "", malformed("a path segment is not canonical")
		}
	}
	if !hasQ {
		return path, "", nil
	}
	if query == "" {
		return "", "", malformed("an empty query has no ?")
	}
	prev := ""
	for i, pair := range strings.Split(query, "&") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || k == "" || !canonicalPart(k) || !canonicalPart(v) {
			return "", "", malformed("a query pair is not canonical")
		}
		if i > 0 && k <= prev {
			return "", "", malformed("query keys are not unique and sorted")
		}
		prev = k
	}
	return path, query, nil
}

// canonicalPart checks one path segment, query key or query value.
func canonicalPart(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if unreserved(c) {
			continue
		}
		if c != '%' || i+2 >= len(s) || !upperHex(s[i+1]) || !upperHex(s[i+2]) {
			return false
		}
		v := unhex(s[i+1])<<4 | unhex(s[i+2])
		if unreserved(v) || v == '/' || v == '\\' || v == 0 {
			return false
		}
		i += 2
	}
	return true
}

func unreserved(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

func upperHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'A' && c <= 'F' }

func unhex(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return c - 'A' + 10
}
