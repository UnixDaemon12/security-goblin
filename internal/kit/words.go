package kit

import (
	"crypto/subtle"
	_ "embed"
	"strings"
	"unicode"
)

// wordlistText is the check-word list (3.6): BIP-39's English list with
// 17 words replaced in place, one of each homophone pair and the unkind
// words; docs/pairing.md 13.4 lists them and the licence. One word per
// line, in index order.
//
//go:embed wordlist.txt
var wordlistText string

// Wordlist is the 2048 check words, by index.
var Wordlist = loadWordlist(wordlistText)

// loadWordlist splits the list and checks 3.6's rules: exactly 2048
// words of 3 to 8 lowercase ASCII letters, unique in their first four.
func loadWordlist(text string) []string {
	if !strings.HasSuffix(text, "\n") {
		panic("kit: the word list does not end in a newline")
	}
	words := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(words) != 2048 {
		panic("kit: the word list does not hold 2048 words")
	}
	prefixes := map[string]bool{}
	for _, w := range words {
		if len(w) < 3 || len(w) > 8 || strings.Trim(w, "abcdefghijklmnopqrstuvwxyz") != "" {
			panic("kit: a check word is not 3 to 8 lowercase letters")
		}
		p := w[:min(4, len(w))]
		if prefixes[p] {
			panic("kit: two check words share their first four letters")
		}
		prefixes[p] = true
	}
	return words
}

// wordIndexes splits the first 66 bits of sas, most significant bit
// first, into six 11-bit indices.
func wordIndexes(sas [9]byte) [6]int {
	var out [6]int
	for i := range out {
		v := 0
		for k := range 11 {
			bit := 11*i + k
			v = v<<1 | int(sas[bit/8]>>(7-bit%8)&1)
		}
		out[i] = v
	}
	return out
}

func wordsOf(sas [9]byte) [6]string {
	var out [6]string
	for i, ix := range wordIndexes(sas) {
		out[i] = Wordlist[ix]
	}
	return out
}

// MatchWords checks what the admin typed against the three words this
// screen asks for (3.6): case-insensitive (ASCII), any white space or
// punctuation between words, exactly three words, each the whole word or
// at least its first four letters. Any other character fails. The
// comparison takes the same time wherever the words differ.
func MatchWords(typed string, want [3]string) bool {
	var tokens [][]byte
	var cur []byte
	ok := true
	for _, r := range typed {
		switch {
		case r >= 'a' && r <= 'z':
			cur = append(cur, byte(r))
		case r >= 'A' && r <= 'Z':
			cur = append(cur, byte(r-'A'+'a'))
		case unicode.Is(unicode.White_Space, r) || unicode.IsPunct(r):
			if len(cur) > 0 {
				tokens = append(tokens, cur)
				cur = nil
			}
		default:
			ok = false
		}
	}
	if len(cur) > 0 {
		tokens = append(tokens, cur)
	}
	if len(tokens) != 3 {
		ok = false
		tokens = [][]byte{nil, nil, nil}
	}
	match := 1
	for i, w := range want {
		match &= wordMatch(tokens[i], w)
	}
	return ok && match == 1
}

// wordMatch is 1 when tok is w or a prefix of w of at least
// min(4, len(w)) letters, compared over a fixed 8 bytes.
func wordMatch(tok []byte, w string) int {
	var a, b [8]byte
	copy(a[:], tok)
	copy(b[:], w)
	n := len(tok)
	if n > 8 {
		n = 9 // never matches, and still compares all 8 bytes
	}
	diff := byte(0)
	for i := range 8 {
		inTok := byte(-subtle.ConstantTimeLessOrEq(i+1, n)) // 0xff for the token's letters
		diff |= inTok & (a[i] ^ b[i])
	}
	lengthOK := subtle.ConstantTimeLessOrEq(min(4, len(w)), n) & subtle.ConstantTimeLessOrEq(n, len(w))
	return subtle.ConstantTimeByteEq(diff, 0) & lengthOK
}
