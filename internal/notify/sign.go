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

// ErrSignature is returned by Verify for any signature that does not check.
var ErrSignature = errors.New("webhook signature invalid")

// Sign returns the X-SG-Signature value for body sent at unix time t:
// "t=<unix>,v1=<hex hmac-sha256(secret, "<unix>." + body)>".
func Sign(secret []byte, t int64, body []byte) string {
	ts := strconv.FormatInt(t, 10)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac(secret, ts, body))
}

func mac(secret []byte, ts string, body []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ts))
	m.Write([]byte{'.'})
	m.Write(body)
	return m.Sum(nil)
}

// Verify checks a signature header as a receiver should: exactly one t and
// one v1 field, the timestamp within tolerance of now (either direction), and
// a constant-time MAC comparison. Receivers should also drop repeated
// X-SG-Delivery ids (deliveries are at least once).
func Verify(secret []byte, header string, body []byte, now time.Time, tolerance time.Duration) error {
	if len(header) > 256 {
		return ErrSignature
	}
	var ts, v1 string
	parts := strings.Split(header, ",")
	if len(parts) != 2 {
		return ErrSignature
	}
	for _, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		switch {
		case !ok:
			return ErrSignature
		case k == "t" && ts == "":
			ts = v
		case k == "v1" && v1 == "":
			v1 = v
		default:
			return ErrSignature
		}
	}
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || ts != strconv.FormatInt(t, 10) {
		return ErrSignature
	}
	if d := now.Sub(time.Unix(t, 0)); d > tolerance || d < -tolerance {
		return ErrSignature
	}
	got, err := hex.DecodeString(v1)
	if err != nil || len(got) != sha256.Size {
		return ErrSignature
	}
	if !hmac.Equal(got, mac(secret, ts, body)) {
		return ErrSignature
	}
	return nil
}
