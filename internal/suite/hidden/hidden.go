// Package hidden holds a credential a setting hands to a constructor (an
// app's key or password, a token, an alert destination) so that it never
// prints.
package hidden

import (
	"fmt"
	"io"
	"log/slog"
)

// placeholder is how a Text prints.
const placeholder = "[hidden]"

// Text is a credential as text. Every fmt verb prints "[hidden]" where fmt
// can call Format: alone, or inside a struct, a slice, a map or a pointer
// through exported fields, so log/slog's text handler does too. Through an
// unexported field fmt cannot call Format and prints the fields instead;
// the value sits behind a pointer, which fmt prints only as an address.
// encoding/json writes "[hidden]". Only Value gives the value. The zero
// Text holds "". A Text cannot be compared with ==: compare Value.
type Text struct {
	v *string
	_ [0]func() // not comparable: == would compare the pointers
}

// New makes a Text of s.
func New(s string) Text { return Text{v: &s} }

// Value is the text itself, to check it or send it; never to print.
func (t Text) Value() string {
	if t.v == nil {
		return ""
	}
	return *t.v
}

// String prints the placeholder.
func (Text) String() string { return placeholder }

// GoString prints the placeholder for %#v.
func (Text) GoString() string { return placeholder }

// Format prints the placeholder for every verb.
func (Text) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, placeholder) }

// LogValue prints the placeholder in log/slog.
func (Text) LogValue() slog.Value { return slog.StringValue(placeholder) }

// MarshalJSON writes the placeholder.
func (Text) MarshalJSON() ([]byte, error) { return []byte(`"` + placeholder + `"`), nil }
