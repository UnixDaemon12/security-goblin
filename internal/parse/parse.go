// Package parse defines the contract between intake and vendor parsers.
//
// Intake turns transport frames into a Record (syslog header already split,
// body bounded). A Parser turns one Record into at most one normalized event.
// Parsers are pure, allocation-conscious, never panic on any input, never
// reflect input in errors, and report what they could not handle.
package parse

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// MaxBody is the largest message body any parser sees. Intake must bound
// framing before allocating; longer frames are counted as oversize and dropped.
const MaxBody = 8192

// Record is one log message after transport framing and syslog header parsing.
//
// Ownership: Body is a sub-slice of Line. When a Record is handed to a sink
// (intake.Sink.Offer) that returns true, the sink owns Body and Line from
// then on; the sender must not touch that memory again. Parsers must not
// retain or modify either slice beyond the Parse call: events copy what
// they keep.
type Record struct {
	Source    string    // trusted source id from config
	Received  time.Time // trusted receipt time
	Epoch     uint32    // process boot epoch, persisted and incremented by the store at startup
	Seq       uint64    // per-source receipt sequence (monotonic within an epoch)
	Timestamp time.Time // header timestamp; zero if absent/unparseable
	Host      string    // header hostname (claimed, untrusted)
	App       string    // header app-name / tag (claimed, untrusted)
	PID       string    // header procid, may be empty
	Facility  int       // -1 if unknown
	Severity  int       // -1 if unknown
	Body      []byte    // message body (after header), <= MaxBody
	Line      []byte    // the whole raw frame, <= MaxBody+512; for RawSHA256/raw retention
}

// Result says what a parser did with a record. Only Parsed yields an event.
type Result uint8

const (
	Unsupported Result = iota // not a format/event this parser knows; counted
	Parsed                    // event produced
	Ignored                   // recognised and deliberately not stored (benign noise); counted
	Malformed                 // looked like this parser's format but failed validation; counted
)

func (r Result) String() string {
	switch r {
	case Parsed:
		return "parsed"
	case Ignored:
		return "ignored"
	case Malformed:
		return "malformed"
	default:
		return "unsupported"
	}
}

// Parser handles one vendor format. Implementations must be safe for
// concurrent use (no mutable state) and must fill Event.Source, Received,
// Parser, ParserVersion, RawSHA256 and SourceEventID.
type Parser interface {
	Name() string    // e.g. "linux.sshd"; valid event.ValidID
	Version() uint16 // bump on any change to output for the same input
	Parse(rec *Record) (event.Event, Result)
}

// Base fills the fields every parser must set from a record. SourceEventID is
// derived from boot epoch, receipt sequence and raw line hash, so identical
// lines received separately (common for syslog) remain distinct events, also
// across restarts. Transports with a vendor event id may override it.
func Base(p Parser, rec *Record) event.Event {
	sum := sha256.Sum256(rec.Line)
	e := event.Event{
		Source:        rec.Source,
		Received:      rec.Received,
		Observed:      rec.Timestamp,
		Host:          event.SanitizeText(rec.Host),
		App:           event.SanitizeText(rec.App),
		Parser:        p.Name(),
		ParserVersion: p.Version(),
		RawSHA256:     sum,
	}
	e.SourceEventID = EventID(rec.Epoch, rec.Seq, sum)
	return e
}

// EventID is "<epoch>.<seq>-<first 12 bytes of line hash, hex>", <= 56 chars.
func EventID(epoch uint32, seq uint64, lineHash [32]byte) string {
	var b [10 + 1 + 20 + 1 + 24]byte
	n := putUint(b[:], uint64(epoch))
	b[n] = '.'
	n++
	n += putUint(b[n:], seq)
	b[n] = '-'
	hex.Encode(b[n+1:], lineHash[:12])
	return string(b[:n+1+24])
}

func putUint(dst []byte, v uint64) int {
	var tmp [20]byte
	i := len(tmp)
	for {
		i--
		tmp[i] = byte('0' + v%10)
		v /= 10
		if v == 0 {
			break
		}
	}
	return copy(dst, tmp[i:])
}

// Registry picks parsers by name. A source is configured with an ordered
// parser list; the first Parsed/Ignored/Malformed result wins, Unsupported
// falls through to the next parser.
type Registry struct{ byName map[string]Parser }

func NewRegistry(ps ...Parser) *Registry {
	r := &Registry{byName: make(map[string]Parser, len(ps))}
	for _, p := range ps {
		if _, dup := r.byName[p.Name()]; dup || !event.ValidID(p.Name()) {
			panic("parse: duplicate or invalid parser name " + p.Name())
		}
		r.byName[p.Name()] = p
	}
	return r
}

func (r *Registry) Get(name string) (Parser, bool) { p, ok := r.byName[name]; return p, ok }

func (r *Registry) Names() []string {
	out := make([]string, 0, len(r.byName))
	for n := range r.byName {
		out = append(out, n)
	}
	return out
}

// Chain runs parsers in order and returns the first non-Unsupported result.
func Chain(ps []Parser, rec *Record) (event.Event, Result, string) {
	for _, p := range ps {
		e, res := p.Parse(rec)
		if res != Unsupported {
			return e, res, p.Name()
		}
	}
	return event.Event{}, Unsupported, ""
}
