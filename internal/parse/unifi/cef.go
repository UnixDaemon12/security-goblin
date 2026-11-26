package unifi

import (
	"bytes"
	"errors"
)

// CEF limits. Bounds are checked before any field is split.
const (
	// MaxRecord is the longest CEF record (header + extension) accepted.
	MaxRecord = 4096
	// MaxPairs is the most extension key=value pairs accepted.
	MaxPairs = 64
	// MaxKeyLen bounds an extension key.
	MaxKeyLen = 64
	// headerFields is the number of pipe-separated CEF header fields.
	headerFields = 7
)

// Fixed errors. They never contain input bytes.
var (
	ErrNotCEF    = errors.New("cef: not a CEF record")
	ErrTooLong   = errors.New("cef: record too long")
	ErrBadHeader = errors.New("cef: malformed header")
	ErrBadExt    = errors.New("cef: malformed extension")
	ErrTooMany   = errors.New("cef: too many extension pairs")
	ErrDuplicate = errors.New("cef: duplicate extension key")
)

// Header holds the seven CEF header fields as raw sub-slices of the input.
// Header fields may contain the escapes \| and \\; compare them with
// FieldEqual or decode them with Unescape. The slices alias the input.
type Header struct {
	Version       []byte // after "CEF:"
	Vendor        []byte
	Product       []byte
	DeviceVersion []byte
	SignatureID   []byte
	Name          []byte
	Severity      []byte
}

// SplitHeader splits "CEF:<ver>|vendor|product|version|sig|name|sev|ext".
// It requires exactly seven unescaped pipes before the extension (pipes in
// the extension are left alone), rejects records over MaxRecord bytes and
// any ASCII control byte, and does not allocate. A backslash may escape any
// byte; only \| and \\ are meaningful in the header.
//
// Not guaranteed: that the fields are semantically valid (callers check
// vendor, version and severity), or that the record came from the claimed
// vendor.
func SplitHeader(rec []byte) (h Header, ext []byte, err error) {
	if len(rec) > MaxRecord {
		return Header{}, nil, ErrTooLong
	}
	if !bytes.HasPrefix(rec, []byte("CEF:")) {
		return Header{}, nil, ErrNotCEF
	}
	for _, c := range rec {
		if c < 0x20 || c == 0x7f {
			return Header{}, nil, ErrBadHeader
		}
	}
	var f [headerFields][]byte
	n, start := 0, 4
	for i := 4; i < len(rec); i++ {
		switch rec[i] {
		case '\\':
			if i+1 >= len(rec) {
				return Header{}, nil, ErrBadHeader
			}
			i++
		case '|':
			f[n] = rec[start:i]
			n++
			start = i + 1
			if n == headerFields {
				return Header{f[0], f[1], f[2], f[3], f[4], f[5], f[6]}, rec[start:], nil
			}
		}
	}
	return Header{}, nil, ErrBadHeader
}

// Pair is one extension key=value. Value is raw (escapes not decoded) and
// aliases the input; use Unescape to decode it.
type Pair struct {
	Key   []byte
	Value []byte
}

// Extension is a bounded, fixed-size set of pairs; it needs no allocation.
type Extension struct {
	pairs [MaxPairs]Pair
	n     int
}

// Len reports the number of pairs.
func (x *Extension) Len() int { return x.n }

// Pair returns pair i (0 <= i < Len).
func (x *Extension) Pair(i int) Pair { return x.pairs[i] }

// Get returns the raw value for key (exact, case-sensitive match).
func (x *Extension) Get(key string) ([]byte, bool) {
	for i := 0; i < x.n; i++ {
		if string(x.pairs[i].Key) == key {
			return x.pairs[i].Value, true
		}
	}
	return nil, false
}

// ParseExtension parses "k1=v1 k2=some value k3=v3" into x. Keys are
// 1..MaxKeyLen bytes of [A-Za-z0-9_.]. A value runs until the space before
// the next valid "key=" or the end; values may contain spaces and the
// escapes \= \\ \n \r. An unescaped '=' that is not preceded by a valid key
// is kept as part of the value. Leading and trailing spaces are trimmed.
// The input must start with a key; more than MaxPairs pairs, a duplicate
// key, or input over MaxRecord bytes is an error (fail closed: a duplicate
// may be an injection through an unescaped value). The UniFi mapper uses a
// variant that keeps duplicates so it can keep sign-in records as
// ambiguous instead of refusing them (see Parse).
//
// Not guaranteed: CEF is ambiguous when a producer fails to escape '=' in a
// value that also contains " word=". Such a value is split as two pairs; if
// the injected key repeats a real key, ParseExtension rejects the record as
// a duplicate, otherwise the extra key is simply unknown to the mapper.
func ParseExtension(ext []byte, x *Extension) error {
	_, err := parseExtension(ext, x, false)
	if err == nil && x.HasDuplicates() {
		err = ErrDuplicate
	}
	if err != nil {
		x.n = 0
	}
	return err
}

// parseExtensionDup is ParseExtension that keeps a record with duplicate
// keys: the pairs are kept in order (Get returns the first occurrence) and
// the caller decides, with Duplicated and HasDuplicates, whether the record
// is still usable. A record with more than MaxPairs pairs is not refused:
// the first MaxPairs pairs are kept and overflow is true, so the caller can
// decide (an attacker may have padded an unescaped value with pairs).
func parseExtensionDup(ext []byte, x *Extension) (overflow bool, err error) {
	overflow, err = parseExtension(ext, x, true)
	if err != nil {
		x.n = 0
		return false, err
	}
	return overflow, nil
}

// HasDuplicates reports whether any key appears more than once (at most
// MaxPairs^2/2 byte comparisons).
func (x *Extension) HasDuplicates() bool {
	for i := 1; i < x.n; i++ {
		for j := 0; j < i; j++ {
			if bytes.Equal(x.pairs[i].Key, x.pairs[j].Key) {
				return true
			}
		}
	}
	return false
}

// Duplicated reports whether key appears more than once.
func (x *Extension) Duplicated(key string) bool {
	seen := false
	for i := 0; i < x.n; i++ {
		if string(x.pairs[i].Key) == key {
			if seen {
				return true
			}
			seen = true
		}
	}
	return false
}

// parseExtension parses ext into x. With keepFirst, an extension with more
// than MaxPairs pairs keeps its first MaxPairs pairs (the pending one and
// the rest are dropped) and reports overflow=true instead of ErrTooMany.
func parseExtension(ext []byte, x *Extension, keepFirst bool) (overflow bool, err error) {
	x.n = 0
	if len(ext) > MaxRecord {
		return false, ErrTooLong
	}
	ext = bytes.Trim(ext, " ")
	if len(ext) == 0 {
		return false, nil
	}
	var keyStart, valStart, lastSpace = 0, -1, -1
	var key []byte
	for i := 0; i < len(ext); i++ {
		c := ext[i]
		switch {
		case c == '\\':
			if valStart < 0 {
				return false, ErrBadExt // escapes are not allowed in keys
			}
			i++ // skip the escaped byte (a trailing lone '\' is kept literally)
		case c == ' ':
			lastSpace = i
		case c == '=':
			if valStart < 0 {
				key = ext[keyStart:i]
				if !validKey(key) {
					return false, ErrBadExt
				}
				valStart = i + 1
				continue
			}
			if lastSpace < valStart {
				continue // '=' inside the first word of a value
			}
			cand := ext[lastSpace+1 : i]
			if !validKey(cand) {
				continue
			}
			if x.n == MaxPairs {
				if keepFirst {
					return true, nil
				}
				return false, ErrTooMany
			}
			x.pairs[x.n] = Pair{Key: key, Value: bytes.TrimRight(ext[valStart:lastSpace], " ")}
			x.n++
			key, valStart = cand, i+1
		}
	}
	if valStart < 0 {
		return false, ErrBadExt // text without any key=
	}
	if x.n == MaxPairs {
		if keepFirst {
			return true, nil
		}
		return false, ErrTooMany
	}
	x.pairs[x.n] = Pair{Key: key, Value: ext[valStart:]}
	x.n++
	return false, nil
}

func validKey(k []byte) bool {
	if len(k) == 0 || len(k) > MaxKeyLen {
		return false
	}
	for _, c := range k {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// Unescape decodes CEF escapes: \| \= \\ to the literal byte, \n and \r to
// newline and carriage return. Any other backslash sequence, and a trailing
// lone backslash, is kept as is. It allocates only when an escape is
// present. The result may contain control characters; sanitize before use.
func Unescape(v []byte) string {
	if bytes.IndexByte(v, '\\') < 0 {
		return string(v)
	}
	out := make([]byte, 0, len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c != '\\' || i+1 >= len(v) {
			out = append(out, c)
			continue
		}
		switch d := v[i+1]; d {
		case '|', '=', '\\':
			out = append(out, d)
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		default:
			out = append(out, c, d)
		}
		i++
	}
	return string(out)
}

// FieldEqual reports whether the raw field equals s after decoding the
// literal escapes \| \= and \\ (the only ones meaningful in a header),
// without allocating. \n and \r are compared literally.
func FieldEqual(raw []byte, s string) bool {
	j := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\\' && i+1 < len(raw) {
			switch d := raw[i+1]; d {
			case '|', '=', '\\':
				c = d
				i++
			}
		}
		if j >= len(s) || s[j] != c {
			return false
		}
		j++
	}
	return j == len(s)
}
