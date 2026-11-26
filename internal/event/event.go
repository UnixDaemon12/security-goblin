// Package event defines Security Goblin's normalized security event (v2).
//
// Every field is bounded and validated. Source identity is assigned by the
// trusted intake path from configuration, never taken from log content.
// Observed is the source's own clock and may be wrong or missing; Received is
// the trusted receipt clock and is what detection windows use.
package event

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits. Changing them is a format change.
const (
	MaxIDLen      = 64   // source id, source event id
	MaxTextLen    = 128  // host, subject, app, protocol, action
	MaxAttrs      = 8    // extra parser attributes
	MaxAttrKeyLen = 32   //
	MaxAttrValLen = 256  //
	MaxRawLen     = 8192 // raw line when raw retention is on
)

var ErrInvalid = errors.New("invalid event")

// Kind is a closed vocabulary. Parsers must map to one of these or report the
// line as unsupported; they never invent kinds.
type Kind string

const (
	AuthAttempt      Kind = "auth.attempt"      // login attempt; see Outcome
	AuthPrivilege    Kind = "auth.privilege"    // sudo/su/privilege elevation
	AccountChange    Kind = "account.change"    // user/group/ACL/role created, changed, removed
	CredentialChange Kind = "credential.change" // password, API token, SSH key added/removed
	ConfigChange     Kind = "config.change"     // device/system configuration changed
	FirewallPacket   Kind = "firewall.packet"   // filter decision; see Action
	SessionEnd       Kind = "session.end"       // logout/disconnect
	ServiceState     Kind = "service.state"     // VM/container/service start/stop
	SourceNotice     Kind = "source.notice"     // collector/source-level notice
)

var kinds = map[Kind]bool{AuthAttempt: true, AuthPrivilege: true, AccountChange: true, CredentialChange: true,
	ConfigChange: true, FirewallPacket: true, SessionEnd: true, ServiceState: true, SourceNotice: true}

// ValidKind reports whether k is in the closed vocabulary.
func ValidKind(k Kind) bool { return kinds[k] }

type Outcome uint8

const (
	OutcomeUnknown Outcome = iota
	OutcomeSuccess
	OutcomeFailure
)

// Action is the firewall decision for FirewallPacket events.
type Action uint8

const (
	ActionNone Action = iota
	ActionPass
	ActionBlock
)

type Attr struct {
	Key   string
	Value string
}

// Event is the normalized record stored and fed to rules.
type Event struct {
	Source        string // trusted, from config
	SourceEventID string // stable per (Source); parsers derive it deterministically
	Kind          Kind
	Outcome       Outcome
	Action        Action
	Observed      time.Time // source clock; zero if absent
	Received      time.Time // trusted receipt clock; required
	Host          string    // reporting host as claimed by the source
	App           string    // program, e.g. sshd, filterlog, pveproxy
	Subject       string    // account/user name as logged
	RemoteAddr    netip.Addr
	RemotePort    uint16
	LocalAddr     netip.Addr
	LocalPort     uint16
	Protocol      string // tcp, udp, icmp, ...
	Parser        string // parser name, e.g. linux.sshd
	ParserVersion uint16
	Attrs         []Attr
	RawSHA256     [32]byte // hash of the raw line; always set
	Raw           []byte   // nil unless raw retention is enabled
}

// Validate checks every bound. It does not judge truthfulness.
func (e *Event) Validate() error {
	switch {
	case !ValidID(e.Source), !ValidID(e.SourceEventID), !ValidKind(e.Kind),
		e.Received.IsZero(), e.Outcome > OutcomeFailure, e.Action > ActionBlock,
		!validText(e.Host), !validText(e.App), !validText(e.Subject), !validText(e.Protocol),
		!ValidID(e.Parser), e.ParserVersion == 0, len(e.Attrs) > MaxAttrs, len(e.Raw) > MaxRawLen:
		return ErrInvalid
	case e.Kind == FirewallPacket && e.Action == ActionNone, e.Kind != FirewallPacket && e.Action != ActionNone:
		return ErrInvalid
	}
	for _, a := range e.Attrs {
		if !validAttrKey(a.Key) || len(a.Value) > MaxAttrValLen || !utf8.ValidString(a.Value) || hasControl(a.Value) {
			return ErrInvalid
		}
	}
	return nil
}

// ContentHash is a canonical hash of the normalized content (excluding
// Received and Raw). The same (Source, SourceEventID) arriving with a
// different ContentHash is a conflict, never an update.
func (e *Event) ContentHash() [32]byte {
	h := sha256.New()
	var b [8]byte
	str := func(s string) {
		binary.BigEndian.PutUint64(b[:], uint64(len(s)))
		h.Write(b[:])
		h.Write([]byte(s))
	}
	str("sg-event-v2")
	str(e.Source)
	str(e.SourceEventID)
	str(string(e.Kind))
	h.Write([]byte{byte(e.Outcome), byte(e.Action)})
	if e.Observed.IsZero() {
		str("")
	} else {
		str(e.Observed.UTC().Format(time.RFC3339Nano))
	}
	str(e.Host)
	str(e.App)
	str(e.Subject)
	str(addrString(e.RemoteAddr))
	binary.BigEndian.PutUint16(b[:2], e.RemotePort)
	h.Write(b[:2])
	str(addrString(e.LocalAddr))
	binary.BigEndian.PutUint16(b[:2], e.LocalPort)
	h.Write(b[:2])
	str(e.Protocol)
	str(e.Parser)
	binary.BigEndian.PutUint16(b[:2], e.ParserVersion)
	h.Write(b[:2])
	binary.BigEndian.PutUint64(b[:], uint64(len(e.Attrs)))
	h.Write(b[:])
	for _, a := range e.Attrs {
		str(a.Key)
		str(a.Value)
	}
	h.Write(e.RawSHA256[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// ValidID accepts 1..64 of [A-Za-z0-9._:-].
func ValidID(s string) bool {
	if len(s) < 1 || len(s) > MaxIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

func validText(s string) bool {
	return len(s) <= MaxTextLen && utf8.ValidString(s) && !hasControl(s)
}

func validAttrKey(s string) bool {
	if len(s) < 1 || len(s) > MaxAttrKeyLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// hasControl reports C0/C1 controls, DEL, line/paragraph separators, every
// Unicode format character (category Cf: bidi embeddings, overrides and
// isolates, LRM/RLM/ALM, zero-width space/joiners, word joiner, invisible
// operators, soft hyphen, BOM, interlinear annotation, tag characters) and
// a few invisible fillers that are letters or marks (combining grapheme
// joiner, Hangul fillers). Such runes let two different strings display
// identically, so they are never stored in event text.
func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x80 {
			if r < 0x20 || r == 0x7f {
				return true
			}
			continue
		}
		if invisible(r) {
			return true
		}
	}
	return false
}

func invisible(r rune) bool {
	switch {
	case r < 0xa0, r == 0x2028, r == 0x2029:
		return true
	case r == 0x034f, r == 0x115f, r == 0x1160, r == 0x3164, r == 0xffa0:
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

// SanitizeText trims s to MaxTextLen bytes on a rune boundary and replaces
// control/bidi characters with '?'. Parsers use it for free-text fields.
func SanitizeText(s string) string { return sanitize(s, MaxTextLen) }

// SanitizeAttr is SanitizeText bounded at MaxAttrValLen.
func SanitizeAttr(s string) string { return sanitize(s, MaxAttrValLen) }

func sanitize(s string, max int) string {
	if !utf8.ValidString(s) {
		s = string([]rune(s)) // replaces invalid bytes with U+FFFD
	}
	out := make([]rune, 0, len(s))
	n := 0
	for _, r := range s {
		if hasControl(string(r)) {
			r = '?'
		}
		l := utf8.RuneLen(r)
		if n+l > max {
			break
		}
		n += l
		out = append(out, r)
	}
	return string(out)
}
