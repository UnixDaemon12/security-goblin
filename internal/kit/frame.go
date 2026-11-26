package kit

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"math"
	"strconv"
	"unicode"
	"unicode/utf8"
)

// MaxNumber is the largest number a frame or header carries: 2^53 - 1, so
// Go's integers and JavaScript's Number agree exactly (3.1).
const MaxNumber = 1<<53 - 1

// Frame writes frame(label, fields...): each field, the label first, as its
// length (4 bytes, big-endian) followed by its bytes (3.1). The label must
// be one the kit knows and the count its fixed count; the reserved receipt
// label is refused.
func Frame(label string, fields ...[]byte) ([]byte, error) {
	n, ok := fieldCounts[label]
	if !ok {
		return nil, malformed("unknown or reserved frame label")
	}
	if len(fields)+1 != n {
		return nil, malformed("wrong field count for " + label)
	}
	size := 4 + len(label)
	for _, f := range fields {
		if uint64(len(f)) > math.MaxUint32 {
			return nil, malformed("frame field too long")
		}
		size += 4 + len(f)
	}
	out := make([]byte, 0, size)
	out = appendField(out, []byte(label))
	for _, f := range fields {
		out = appendField(out, f)
	}
	return out, nil
}

// mustFrame is Frame for labels and counts fixed in this package.
func mustFrame(label string, fields ...[]byte) []byte {
	b, err := Frame(label, fields...)
	if err != nil {
		panic("kit: a frame this package builds is malformed")
	}
	return b
}

func appendField(out, f []byte) []byte {
	out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
	return append(out, f...)
}

// ParseFrame reads b as exactly one frame under label: the first field
// must be label, the field count its fixed count, and no byte may follow.
// It returns the fields after the label; they share b's memory.
func ParseFrame(b []byte, label string) ([][]byte, error) {
	fields, rest, err := splitFrame(b, label)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, malformed("bytes after the frame")
	}
	return fields, nil
}

// parsePadded reads b as one frame under label followed only by zero
// bytes, as in the pairing boxes and the response body (3.1, 6.3).
func parsePadded(b []byte, label string) ([][]byte, error) {
	fields, rest, err := splitFrame(b, label)
	if err != nil {
		return nil, err
	}
	var or byte
	for _, c := range rest {
		or |= c
	}
	if or != 0 {
		return nil, malformed("padding is not all zero")
	}
	return fields, nil
}

func splitFrame(b []byte, label string) (fields [][]byte, rest []byte, err error) {
	n, ok := fieldCounts[label]
	if !ok {
		return nil, nil, malformed("unknown or reserved frame label")
	}
	all := make([][]byte, 0, n)
	for i := range n {
		if len(b) < 4 {
			return nil, nil, malformed("frame cut short")
		}
		l := binary.BigEndian.Uint32(b)
		b = b[4:]
		if uint64(l) > uint64(len(b)) {
			return nil, nil, malformed("frame field longer than the frame")
		}
		all = append(all, b[:l:l])
		b = b[l:]
		if i == 0 && string(all[0]) != label {
			return nil, nil, mismatch("frame has another label")
		}
	}
	return all[1:], b, nil
}

// Num is a number field: ASCII decimal, no sign, no leading zeros ("0" for
// zero), at most MaxNumber (3.1).
func Num(n uint64) ([]byte, error) {
	if n > MaxNumber {
		return nil, malformed("number above 2^53-1")
	}
	return strconv.AppendUint(nil, n, 10), nil
}

// ParseNum reads a number field; any other form is malformed.
func ParseNum(b []byte) (uint64, error) {
	if len(b) == 0 || len(b) > 16 || (len(b) > 1 && b[0] == '0') {
		return 0, malformed("number not in canonical form")
	}
	var n uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, malformed("number not in canonical form")
		}
		n = n*10 + uint64(c-'0')
	}
	if n > MaxNumber {
		return 0, malformed("number above 2^53-1")
	}
	return n, nil
}

// Text limits (3.1).
const (
	MaxName     = 64 // a self-declared name, in bytes
	MaxSoftware = 32 // software and version, in bytes each
)

// checkText refuses text that is empty, longer than max bytes, not UTF-8,
// or holds a character that is not printable (unicode.IsPrint: letters,
// marks, numbers, punctuation, symbols and the ASCII space). Control,
// format (bidi included) and line-break characters are refused.
func checkText(s string, max int) error {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return malformed("text empty, too long or not UTF-8")
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return malformed("text holds a character that is not printable")
		}
	}
	return nil
}

// B64 is base64url without padding, as JSON bodies and the suite headers
// carry binary fields (3.1).
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// ParseB64 decodes canonical base64url without padding: no padding, no
// line breaks, no non-zero trailing bits, nothing that would re-encode to
// other text.
func ParseB64(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, malformed("not canonical base64url")
	}
	return b, nil
}

// parseB64Len is ParseB64 that also requires exactly n bytes.
func parseB64Len(s string, n int) ([]byte, error) {
	if len(s) != base64.RawURLEncoding.EncodedLen(n) {
		return nil, malformed("base64url field of the wrong length")
	}
	b, err := ParseB64(s)
	if err != nil {
		return nil, err
	}
	if len(b) != n {
		return nil, malformed("base64url field of the wrong length")
	}
	return b, nil
}

func parseB64Into(dst []byte, s string) error {
	b, err := parseB64Len(s, len(dst))
	if err != nil {
		return err
	}
	copy(dst, b)
	return nil
}

func isZero(b []byte) bool { return bytes.Count(b, []byte{0}) == len(b) }
