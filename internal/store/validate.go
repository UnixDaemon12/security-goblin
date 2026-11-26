package store

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// Batch and list bounds. Requests outside them are refused with ErrInvalid.
const (
	MaxBatchEvents   = 10000
	MaxBatchFindings = 2000
	MaxBatchCounters = 1024

	MaxRecentEvents     = 100000
	MaxIncidentPage     = 200
	MaxEventPage        = 500
	MaxEvidencePage     = 500
	MaxAuditPage        = 500
	MaxIncidentFindings = 500 // findings/notes/history returned by GetIncident (newest first)

	MaxUsers   = 1000
	MaxTokens  = 1000
	MaxSources = 1000

	maxGroupKey = 256
	maxTitle    = 256
	maxQuery    = 128
	maxNote     = 4096
	maxReason   = 1024
	maxActor    = 128
	maxSetting  = 4096
)

// GroupWindow is how long after an incident's last finding a new finding with
// the same RuleID+GroupKey still joins it (if the incident is not resolved).
const GroupWindow = 24 * time.Hour

// clampLimit applies the store's page-size policy: 0 selects def, values in
// 1..max are used, anything else is ErrInvalid.
func clampLimit(n, def, max int) (int, error) {
	switch {
	case n == 0:
		return def, nil
	case n < 0 || n > max:
		return 0, fmt.Errorf("%w: limit out of range", ErrInvalid)
	}
	return n, nil
}

// plainText accepts valid UTF-8 without control or bidi characters, within
// [minLen, maxLen] bytes.
func plainText(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 ||
			(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return true
}

// noteText accepts valid UTF-8 1..maxNote bytes; tab, LF and CR are allowed,
// other C0 controls and DEL are not. It is stored as typed and must be
// escaped on output.
func noteText(s string) bool {
	if len(s) < 1 || len(s) > maxNote || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7f {
			return false
		}
	}
	return true
}

// validEvent applies event.Validate plus the store's representability rules.
func validEvent(e *event.Event) bool {
	if e.Validate() != nil || !trustedOK(e.Received) {
		return false
	}
	return addrText(e.RemoteAddr) && addrText(e.LocalAddr)
}

func addrText(a netip.Addr) bool { return !a.IsValid() || len(a.String()) <= 64 }

// ipKey is the indexed form of an address: family byte then address bytes.
// IPv4-mapped IPv6 is unmapped so CIDR searches match either spelling.
func ipKey(a netip.Addr) []byte {
	if !a.IsValid() {
		return nil
	}
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return append([]byte{4}, b[:]...)
	}
	b := a.As16()
	return append([]byte{6}, b[:]...)
}

// prefixRange returns the inclusive ipKey range covered by a textual address
// or CIDR prefix (at most 64 bytes).
func prefixRange(s string) (lo, hi []byte, err error) {
	bad := fmt.Errorf("%w: remote filter", ErrInvalid)
	if len(s) == 0 || len(s) > 64 {
		return nil, nil, bad
	}
	var p netip.Prefix
	if a, e := netip.ParseAddr(s); e == nil {
		a = a.Unmap().WithZone("")
		p = netip.PrefixFrom(a, a.BitLen())
	} else if q, e := netip.ParsePrefix(s); e == nil {
		if q.Addr().Is4In6() && q.Bits() >= 96 {
			q = netip.PrefixFrom(q.Addr().Unmap(), q.Bits()-96)
		}
		p = q.Masked()
	} else {
		return nil, nil, bad
	}
	if !p.IsValid() {
		return nil, nil, bad
	}
	first := p.Addr()
	lo = ipKey(first)
	hi = append([]byte(nil), lo...)
	// Set host bits to one.
	bits := p.Bits()
	for i := 1; i < len(hi); i++ {
		for b := 0; b < 8; b++ {
			bit := (i-1)*8 + b
			if bit >= bits {
				hi[i] |= 0x80 >> b
			}
		}
	}
	return lo, hi, nil
}

// normFinding is a validated finding with its evidence set hash. The hash
// is the finding's identity for deduplication (with RuleID and GroupKey):
// for findings with evidence it covers the sorted, deduplicated reference
// set; for findings without evidence it covers the finding's At.
type normFinding struct {
	f        *detect.Finding
	refs     []detect.EventRef // deduplicated, original order
	evidence [32]byte
	at       int64
}

func validFinding(f *detect.Finding) (normFinding, bool) {
	n := normFinding{f: f}
	if !event.ValidID(f.RuleID) || f.Severity < detect.SevInfo || f.Severity > detect.SevCritical ||
		f.Confidence < detect.ConfLow || f.Confidence > detect.ConfHigh ||
		!plainText(f.GroupKey, 1, maxGroupKey) || !plainText(f.Title, 1, maxTitle) ||
		!trustedOK(f.At) || (f.Source != "" && !event.ValidID(f.Source)) ||
		!plainText(f.Subject, 0, event.MaxTextLen) || f.Count < 0 ||
		len(f.Evidence) > detect.MaxEvidence {
		return n, false
	}
	if f.RemoteAddr != "" {
		a, err := netip.ParseAddr(f.RemoteAddr)
		if err != nil || len(f.RemoteAddr) > 64 || a.String() != f.RemoteAddr {
			return n, false
		}
	}
	seen := make(map[detect.EventRef]bool, len(f.Evidence))
	for _, r := range f.Evidence {
		if !event.ValidID(r.Source) || !event.ValidID(r.SourceEventID) {
			return n, false
		}
		if !seen[r] {
			seen[r] = true
			n.refs = append(n.refs, r)
		}
	}
	sorted := append([]detect.EventRef(nil), n.refs...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Source != sorted[j].Source {
			return sorted[i].Source < sorted[j].Source
		}
		return sorted[i].SourceEventID < sorted[j].SourceEventID
	})
	h := sha256.New()
	var b [8]byte
	str := func(s string) {
		binary.BigEndian.PutUint64(b[:], uint64(len(s)))
		h.Write(b[:])
		h.Write([]byte(s))
	}
	n.at = f.At.UnixNano()
	if len(sorted) == 0 {
		// A finding with no event evidence (source.silent fires from Tick)
		// is identified by its trusted time: a retransmit of the same
		// finding is idempotent, while a later episode of the same group
		// (different At) is a new finding and never swallowed.
		str("sg-evidence-none-v1")
		binary.BigEndian.PutUint64(b[:], uint64(n.at))
		h.Write(b[:])
	} else {
		str("sg-evidence-v1")
		for _, r := range sorted {
			str(r.Source)
			str(r.SourceEventID)
		}
	}
	copy(n.evidence[:], h.Sum(nil))
	return n, true
}

func validCounter(c *SourceCounter) bool {
	if c.Source != "" && !event.ValidID(c.Source) {
		return false
	}
	const max = 1<<63 - 1
	for _, v := range []uint64{c.Parsed, c.Ignored, c.Unsupported, c.Malformed, c.Oversize, c.Dropped, c.Refused} {
		if v > max {
			return false
		}
	}
	return c.LastReceipt.IsZero() || trustedOK(c.LastReceipt)
}

// satAdd adds two non-negative int64 values, saturating at MaxInt64.
func satAdd(a int64, d uint64) int64 {
	const max = 1<<63 - 1
	if d > uint64(max-a) {
		return max
	}
	return a + int64(d)
}

func validStatus(s Status) bool { return s == StatusOpen || s == StatusAck || s == StatusResolved }

// MaxSettingBytes is the largest value PutSetting accepts (bytes of UTF-8).
const MaxSettingBytes = maxSetting

// TrustedTimeOK reports whether t is inside the store's trusted time range
// (1971-01-01 to 2200-01-01 UTC). Event.Received, Finding.At and counter
// LastReceipt outside it are refused by ApplyBatch with ErrInvalid; callers
// with a wrong host clock should check before batching.
func TrustedTimeOK(t time.Time) bool { return trustedOK(t) }

// CheckEvent reports whether ApplyBatch would accept e as a batch event
// (event.Validate plus the store's own representability rules). It returns
// nil or an error wrapping ErrInvalid; it never includes event content.
func CheckEvent(e *event.Event) error {
	if !validEvent(e) {
		return fmt.Errorf("%w: event", ErrInvalid)
	}
	if _, err := encodeAttrs(e.Attrs); err != nil {
		return fmt.Errorf("%w: event attributes", ErrInvalid)
	}
	return nil
}

// CheckFinding reports whether ApplyBatch would accept f's own fields. It
// does not check that f's evidence exists (that needs the database). It
// returns nil or an error wrapping ErrInvalid.
func CheckFinding(f *detect.Finding) error {
	if _, ok := validFinding(f); !ok {
		return fmt.Errorf("%w: finding", ErrInvalid)
	}
	return nil
}

// CheckCounter reports whether ApplyBatch would accept c. It returns nil or
// an error wrapping ErrInvalid.
func CheckCounter(c *SourceCounter) error {
	if !validCounter(c) {
		return fmt.Errorf("%w: counter", ErrInvalid)
	}
	return nil
}
