// Package kit is the homelab/1 pairing and signing kit that docs/pairing.md
// defines: the frames and field encodings, the pairing code, the pairing
// key schedule and its boxes, the check words, identity keys and their
// IDs, the signed request and the sealed response, the statements, the
// nonce cache and the sealing of identity keys at rest. Gluarr, Atlas and
// Orbit build the same bytes from it; the vectors in testdata/pairing pin
// them.
//
// The kit serves no route, opens no socket and keeps no pairing state: the
// suite guard, the windows, sessions and records are the caller's. It uses
// the standard library only, and composes X25519, HKDF-SHA-256,
// HMAC-SHA-256, AES-256-GCM, Ed25519 and SHA-256 exactly as the spec says.
//
// Every type that holds a private key, a seed, the pairing code, a key
// derived from a shared secret or the consumer's unrevealed nonce prints
// only its name, for every fmt verb and in log/slog, and keeps what it
// holds two pointers deep.
package kit

import "errors"

// Labels: the first field of every frame (docs/pairing.md 3.1, 6.1). Each
// has a fixed field count (fieldCounts).
const (
	LabelTranscript   = "homelab/1 pair v1 transcript"
	LabelCommit       = "homelab/1 pair v1 commit"
	LabelGate         = "homelab/1 pair v1 gate"
	LabelBoxC         = "homelab/1 pair v1 box-c"
	LabelBoxP         = "homelab/1 pair v1 box-p"
	LabelPop          = "homelab/1 pair-pop v1"
	LabelKeyID        = "homelab/1 key-id v1"
	LabelRequest      = "homelab/1 request v1"
	LabelResponse     = "homelab/1 response v1"
	LabelResponseBody = "homelab/1 response-body v1"
	LabelAttached     = "homelab/1 attached v1"
	LabelRotate       = "homelab/1 rotate v1"
	LabelRevoke       = "homelab/1 revoke v1"
	LabelBundles      = "homelab/1 bundles v1"
	LabelReverse      = "homelab/1 reverse v1"
	LabelTLSIdentity  = "homelab/1 tls-identity v1"
	LabelSeal         = "homelab/1 identity seal v1"

	// LabelReceipt is reserved for delivery receipts (6.1). Its fields are
	// not defined yet, so Frame and ParseFrame refuse it.
	LabelReceipt = "homelab/1 receipt v1"
)

// The transcript steps' labels (3.2 to 3.4). They are bare words: the
// chain they are hashed into starts from T0, which carries LabelTranscript.
const (
	stepStart      = "start"
	stepStartReply = "start-reply"
	stepReveal     = "reveal"
	stepBoxC       = "box-c"
	stepTagC       = "tag-c"
	stepBoxP       = "box-p"
)

// HKDF info strings (3.2, 3.3, 6.3, 6.7).
const (
	infoGate       = "homelab/1 pair v1 gate"
	infoC2PEnc     = "homelab/1 pair v1 c2p enc"
	infoC2PConfirm = "homelab/1 pair v1 c2p confirm"
	infoP2CEnc     = "homelab/1 pair v1 p2c enc"
	infoP2CConfirm = "homelab/1 pair v1 p2c confirm"
	infoSAS        = "homelab/1 pair v1 sas"
	infoResponse   = "homelab/1 response v1 enc"
	infoSeal       = "homelab/1 identity seal v1"
)

// fieldCounts is every label's field count, the label included. A frame
// with another count is malformed, so trailing zero padding can never be
// read as an empty field.
var fieldCounts = map[string]int{
	LabelTranscript:   1,
	LabelCommit:       3,
	LabelGate:         5,
	LabelBoxC:         7,
	LabelBoxP:         7,
	LabelPop:          8,
	LabelKeyID:        2,
	LabelRequest:      15,
	LabelResponse:     14,
	LabelResponseBody: 3,
	LabelAttached:     4,
	LabelRotate:       8,
	LabelRevoke:       4,
	LabelBundles:      4,
	LabelReverse:      5,
	LabelTLSIdentity:  4,
	LabelSeal:         3,
	stepStart:         6,
	stepStartReply:    4,
	stepReveal:        4,
	stepBoxC:          2,
	stepTagC:          2,
	stepBoxP:          2,
}

// signedLabels are the labels whose frames are signed with Ed25519; each
// signature type must fail as every other (6.1).
var signedLabels = []string{LabelRequest, LabelResponse, LabelRotate, LabelPop}

// Failure kinds. Every error the kit returns matches exactly one of them
// with errors.Is; none holds key material, a code or a body.
var (
	// ErrMalformed: bytes or text that are not in their one canonical form,
	// out of range, of the wrong length or under the wrong label.
	ErrMalformed = errors.New("kit: malformed")
	// ErrSignature: a signature, MAC, gate or AEAD tag that does not verify.
	ErrSignature = errors.New("kit: does not verify")
	// ErrMismatch: well formed and authentic, but bound to another key,
	// request, role or slot than the one expected.
	ErrMismatch = errors.New("kit: bound elsewhere")
	// ErrWeakKey: a public key of small order, or an X25519 exchange whose
	// shared secret is all zero bytes.
	ErrWeakKey = errors.New("kit: weak key")
)

type kitError struct {
	kind error
	msg  string
}

func (e *kitError) Error() string { return "kit: " + e.msg }
func (e *kitError) Unwrap() error { return e.kind }

func malformed(msg string) error { return &kitError{ErrMalformed, msg} }
func badSig(msg string) error    { return &kitError{ErrSignature, msg} }
func mismatch(msg string) error  { return &kitError{ErrMismatch, msg} }
func weak(msg string) error      { return &kitError{ErrWeakKey, msg} }
