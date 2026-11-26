package kit

import (
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"unicode"
)

// crockford is Crockford's base32 alphabet: no I, L, O or U.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// CodeLen is the pairing code's length: 25 data characters (125 random
// bits) and one Luhn mod 32 check character, last (1).
const CodeLen = 26

// codePrefixes are the display-only tool prefixes (1).
var codePrefixes = []string{"GLU", "ATL", "ORB"}

// Code is a pairing code: 16 bytes whose top 3 bits are zero (1). It is
// shown once and never logged: it prints as "kit.Code" for every fmt verb
// and in log/slog, and holds its bytes two pointers deep. Text gives the
// code for the one place that shows it. The zero Code holds no code; every
// use of it fails.
type Code struct{ code **[16]byte }

// String gives "kit.Code".
func (Code) String() string { return "kit.Code" }

// GoString gives "kit.Code".
func (c Code) GoString() string { return c.String() }

// Format gives "kit.Code" for every verb and flag.
func (c Code) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// LogValue gives "kit.Code" in log/slog.
func (c Code) LogValue() slog.Value { return slog.StringValue(c.String()) }

// NewCode draws a fresh code from the system's CSPRNG.
func NewCode() Code {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails: crypto/rand crashes the program instead
	b[0] &= 0x1f
	c, _ := codeFromBytes(b[:])
	clear(b[:])
	return c
}

func codeFromBytes(b []byte) (Code, error) {
	if len(b) != 16 || b[0]&0xe0 != 0 {
		return Code{}, malformed("a code is 16 bytes with the top 3 bits zero")
	}
	p := new([16]byte)
	copy(p[:], b)
	return Code{&p}, nil
}

// bytes is the code's raw bytes, or nil for the zero or an erased Code.
func (c Code) bytes() []byte {
	if c.code == nil || *c.code == nil {
		return nil
	}
	return (*c.code)[:]
}

// Erase clears the code's bytes and drops them; every copy of this Code is
// then erased too, and can prove nothing again (1).
func (c Code) Erase() {
	if c.code == nil || *c.code == nil {
		return
	}
	clear((*c.code)[:])
	*c.code = nil
}

// Text is the code's canonical form: 26 Crockford base32 characters, the
// check character last, no prefix and no spaces. Display groups are the
// page's (with CSS), never part of the text. The zero Code gives "".
func (c Code) Text() string {
	b := c.bytes()
	if b == nil {
		return ""
	}
	var out [CodeLen]byte
	// 125 bits, most significant first: the value's low 125 bits.
	for i := range CodeLen - 1 {
		shift := 120 - 5*i
		out[i] = crockford[bits5(b, shift)]
	}
	out[CodeLen-1] = crockford[luhn32(out[:CodeLen-1])]
	s := string(out[:])
	clear(out[:])
	return s
}

// bits5 is the 5 bits of the 128-bit big-endian value b at bit shift
// (counted from the least significant bit).
func bits5(b []byte, shift int) byte {
	var v byte
	for k := range 5 {
		bit := shift + k
		byteIdx := 15 - bit/8
		v |= ((b[byteIdx] >> (bit % 8)) & 1) << k
	}
	return v
}

// luhn32 is the Luhn mod 32 check value of data, given as Crockford
// characters: the factor 2 falls on the rightmost data character.
func luhn32(data []byte) int {
	sum, factor := 0, 2
	for i := len(data) - 1; i >= 0; i-- {
		add := factor * strings.IndexByte(crockford, data[i])
		sum += add/32 + add%32
		factor = 3 - factor
	}
	return (32 - sum%32) % 32
}

// ParseCode turns what the admin pasted or typed into a Code, in the
// order 1 fixes: strip Unicode white space, zero-width characters and
// dashes; uppercase (ASCII only: any other letter is refused); drop a tool
// prefix only when exactly 29 characters remain and the first three are
// GLU, ATL or ORB; require exactly 26; map O to 0 and I and L to 1; verify
// the check character; decode. Any failure is malformed, before any
// network call.
func ParseCode(s string) (Code, error) {
	kept, err := strippedUpper(s) // steps 1 and 2
	defer func() { clear(kept) }()
	if err != nil {
		return Code{}, err
	}
	data := dropPrefix(kept)  // step 3
	if len(data) != CodeLen { // step 4
		return Code{}, malformed("a code is 26 characters")
	}
	if err := unconfuse(data); err != nil { // step 5
		return Code{}, err
	}
	if crockford[luhn32(data[:CodeLen-1])] != data[CodeLen-1] { // step 6
		return Code{}, malformed("the code's check character does not match")
	}
	return decodeCode(data) // step 7
}

var errCodeAlphabet = malformed("the code holds a character outside its alphabet")

// strippedUpper drops the stripped characters and uppercases ASCII
// letters. Any other non-ASCII character is refused; the characters kept
// so far are returned for the caller to clear.
func strippedUpper(s string) ([]byte, error) {
	var kept []byte
	for _, r := range s {
		switch {
		case stripped(r):
			continue
		case r >= 'a' && r <= 'z':
			kept = append(kept, byte(r-'a'+'A'))
		case r < 0x80:
			kept = append(kept, byte(r))
		default:
			return kept, errCodeAlphabet
		}
	}
	return kept, nil
}

// dropPrefix drops a tool prefix only when exactly 29 characters remain
// and the first three are one: the length decides, not the letters.
func dropPrefix(kept []byte) []byte {
	if len(kept) != CodeLen+3 {
		return kept
	}
	for _, p := range codePrefixes {
		if string(kept[:3]) == p {
			return kept[3:]
		}
	}
	return kept
}

// unconfuse maps O to 0 and I and L to 1 in place, and refuses any
// character outside Crockford's alphabet.
func unconfuse(data []byte) error {
	for i, c := range data {
		switch c {
		case 'O':
			data[i] = '0'
		case 'I', 'L':
			data[i] = '1'
		}
		if strings.IndexByte(crockford, data[i]) < 0 {
			return errCodeAlphabet
		}
	}
	return nil
}

// decodeCode turns the 25 data characters, 5 bits each with the most
// significant first, into the code's 16 bytes.
func decodeCode(data []byte) (Code, error) {
	var b [16]byte
	defer clear(b[:])
	for i := range CodeLen - 1 {
		v := strings.IndexByte(crockford, data[i])
		shift := 120 - 5*i
		for k := range 5 {
			if v>>k&1 == 1 {
				bit := shift + k
				b[15-bit/8] |= 1 << (bit % 8)
			}
		}
	}
	return codeFromBytes(b[:])
}

// zeroWidth are the invisible characters a copy can carry, stripped like
// white space: zero width space, non-joiner and joiner, word joiner, the
// byte order mark and the soft hyphen.
var zeroWidth = []rune{'\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad'}

// stripped reports whether r is removed before a code is read: Unicode
// White_Space, Dash or Pd, or a zero-width character.
func stripped(r rune) bool {
	if unicode.Is(unicode.White_Space, r) || unicode.Is(unicode.Dash, r) || unicode.Is(unicode.Pd, r) {
		return true
	}
	for _, z := range zeroWidth {
		if r == z {
			return true
		}
	}
	return false
}
