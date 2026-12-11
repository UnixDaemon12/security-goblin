package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Header names on every delivery.
const (
	HeaderSignature = "X-SG-Signature"
	HeaderDelivery  = "X-SG-Delivery"
	HeaderEvent     = "X-SG-Event"
)

// Limits on the signature header and the delivery id.
const (
	// MaxSignatureHeader is the longest X-SG-Signature value a verifier
	// accepts. "t=<unix>,v1=<64 hex>,v2=<64 hex>" is under 160 bytes.
	MaxSignatureHeader = 256
	// MaxDeliveryID is the longest X-SG-Delivery value that can be signed
	// or verified. Ids sent today are 32 hex characters.
	MaxDeliveryID = 64
	// maxSignatureFields bounds the comma-separated fields a verifier reads.
	maxSignatureFields = 8
)

// ErrSignature is returned by Verify and VerifyDelivery for any signature
// that does not check.
var ErrSignature = errors.New("webhook signature invalid")

// ErrDeliveryID is returned by SignDelivery and VerifyDelivery for a delivery
// id that is empty, longer than MaxDeliveryID, or holds a character other
// than an ASCII letter, digit, '-' or '_'.
var ErrDeliveryID = errors.New("webhook delivery id invalid")

// Sign returns a legacy X-SG-Signature value for body sent at unix time t,
// with only the v1 field: "t=<unix>,v1=<hex hmac-sha256(secret, "<unix>." +
// body)>". v1 does not cover the delivery id; use SignDelivery.
func Sign(secret []byte, t int64, body []byte) string {
	ts := strconv.FormatInt(t, 10)
	return "t=" + ts + ",v1=" + hex.EncodeToString(macV1(secret, ts, body))
}

// SignDelivery returns the X-SG-Signature value for body sent at unix time t
// with the given X-SG-Delivery id:
//
//	t=<unix>,v1=<hex hmac-sha256(secret, "<unix>." + body)>,v2=<hex hmac-sha256(secret, "v2.<unix>.<delivery>." + body)>
//
// v2 binds the delivery id, so a captured request cannot be resent under a
// fresh id to get past a receiver's de-duplication. v1 is kept for receivers
// that do not check v2 yet.
func SignDelivery(secret []byte, t int64, delivery string, body []byte) (string, error) {
	if !ValidDeliveryID(delivery) {
		return "", ErrDeliveryID
	}
	ts := strconv.FormatInt(t, 10)
	return "t=" + ts +
		",v1=" + hex.EncodeToString(macV1(secret, ts, body)) +
		",v2=" + hex.EncodeToString(macV2(secret, ts, delivery, body)), nil
}

// ValidDeliveryID reports whether id can be signed: 1 to MaxDeliveryID ASCII
// letters, digits, '-' or '_'. That excludes the '.' and ',' separators and
// every control or non-ASCII character.
func ValidDeliveryID(id string) bool {
	if id == "" || len(id) > MaxDeliveryID {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

func macV1(secret []byte, ts string, body []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ts))
	m.Write([]byte{'.'})
	m.Write(body)
	return m.Sum(nil)
}

// macV2 starts with "v2." so that no v2 input is also a v1 input (those start
// with a digit): a v2 MAC can never be passed off as a v1 MAC over another
// body to a receiver that still accepts v1.
func macV2(secret []byte, ts, delivery string, body []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("v2."))
	m.Write([]byte(ts))
	m.Write([]byte{'.'})
	m.Write([]byte(delivery))
	m.Write([]byte{'.'})
	m.Write(body)
	return m.Sum(nil)
}

// sigFields is a parsed signature header.
type sigFields struct {
	ts     string
	t      int64
	v1, v2 []byte // nil when absent
}

// parseSignature reads a signature header: at most MaxSignatureHeader bytes
// and maxSignatureFields fields, each "key=value" with a non-empty key, no
// key twice, exactly one canonical decimal t, and v1/v2 (when present) each
// a 32-byte hex MAC. Unknown keys are ignored so that a later field does not
// break this verifier. At least one of v1 and v2 must be present.
func parseSignature(header string) (sigFields, error) {
	var f sigFields
	if len(header) > MaxSignatureHeader {
		return f, ErrSignature
	}
	parts := strings.Split(header, ",")
	if len(parts) > maxSignatureFields {
		return f, ErrSignature
	}
	seen := make(map[string]bool, len(parts))
	var haveT bool
	for _, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		if !ok || k == "" || seen[k] {
			return f, ErrSignature
		}
		seen[k] = true
		switch k {
		case "t":
			t, err := strconv.ParseInt(v, 10, 64)
			if err != nil || v != strconv.FormatInt(t, 10) {
				return f, ErrSignature
			}
			f.ts, f.t, haveT = v, t, true
		case "v1", "v2":
			b, err := hex.DecodeString(v)
			if err != nil || len(b) != sha256.Size {
				return f, ErrSignature
			}
			if k == "v1" {
				f.v1 = b
			} else {
				f.v2 = b
			}
		}
	}
	if !haveT || (f.v1 == nil && f.v2 == nil) {
		return f, ErrSignature
	}
	return f, nil
}

func fresh(t int64, now time.Time, tolerance time.Duration) bool {
	d := now.Sub(time.Unix(t, 0))
	return d <= tolerance && d >= -tolerance
}

// Verify checks only the legacy v1 field, which does not cover the delivery
// id: the header must hold one t and one v1 (a v2 field is allowed and not
// checked), the timestamp within tolerance of now (either direction), and the
// MAC is compared in constant time.
//
// Deprecated: v1 lets a captured request be resent under a new X-SG-Delivery
// id. Use VerifyDelivery.
func Verify(secret []byte, header string, body []byte, now time.Time, tolerance time.Duration) error {
	f, err := parseSignature(header)
	if err != nil || f.v1 == nil || !fresh(f.t, now, tolerance) {
		return ErrSignature
	}
	if !hmac.Equal(f.v1, macV1(secret, f.ts, body)) {
		return ErrSignature
	}
	return nil
}

// VerifyDelivery checks a signature header as a receiver should, with the
// request's X-SG-Delivery value as delivery. The delivery id must pass
// ValidDeliveryID (else ErrDeliveryID) and the timestamp must be within
// tolerance of now (either direction). When the header has a v2 field, v2
// must match in constant time and v1 is ignored. When it has only v1, it is
// accepted on a v1 match only if allowV1 is true (for senders that predate
// v2); v1 does not bind the delivery id. Receivers should still drop
// repeated delivery ids (deliveries are at least once).
func VerifyDelivery(secret []byte, header, delivery string, body []byte, now time.Time, tolerance time.Duration, allowV1 bool) error {
	if !ValidDeliveryID(delivery) {
		return ErrDeliveryID
	}
	f, err := parseSignature(header)
	if err != nil || !fresh(f.t, now, tolerance) {
		return ErrSignature
	}
	switch {
	case f.v2 != nil:
		if !hmac.Equal(f.v2, macV2(secret, f.ts, delivery, body)) {
			return ErrSignature
		}
	case allowV1:
		if !hmac.Equal(f.v1, macV1(secret, f.ts, body)) {
			return ErrSignature
		}
	default:
		return ErrSignature
	}
	return nil
}
