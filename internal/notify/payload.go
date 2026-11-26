package notify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Format selects the body shape.
type Format string

const (
	FormatJSON Format = "json" // default: signed JSON document
	FormatNtfy Format = "ntfy" // ntfy-style: plain text body + Title/Priority/Tags headers (still signed)
)

// Event type strings as sent.
const (
	TypeOpened    = "incident.opened"
	TypeEscalated = "incident.escalated"
	TypeReopened  = "incident.reopened"
	TypeSummary   = "incident.summary"
	TypeTest      = "test"
)

type evType uint8

const (
	evOpened evType = iota + 1
	evEscalated
	evReopened
)

func (t evType) String() string {
	switch t {
	case evOpened:
		return TypeOpened
	case evEscalated:
		return TypeEscalated
	case evReopened:
		return TypeReopened
	}
	return "unknown"
}

// MaxSummaryIDs bounds the incident ids listed in a summary.
const MaxSummaryIDs = 100

type incidentDoc struct {
	ID         int64  `json:"id"`
	RuleID     string `json:"rule_id"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Status     string `json:"status"`
	Opened     string `json:"opened"`
	LastSeen   string `json:"last_seen"`
	Findings   int    `json:"findings"`
	Source     string `json:"source"`
	// Opt-in only (setting notify.include_details=1).
	Subject    *string `json:"subject,omitempty"`
	RemoteAddr *string `json:"remote_addr,omitempty"`
}

type summaryDoc struct {
	Events      int     `json:"events"`
	Opened      int     `json:"opened"`
	Escalated   int     `json:"escalated"`
	Reopened    int     `json:"reopened"`
	MaxSeverity string  `json:"max_severity"`
	IncidentIDs []int64 `json:"incident_ids"`
	Truncated   bool    `json:"truncated"`
}

type document struct {
	API      string       `json:"api"`
	Type     string       `json:"type"`
	Incident *incidentDoc `json:"incident,omitempty"`
	Summary  *summaryDoc  `json:"summary,omitempty"`
	Health   *healthDoc   `json:"health,omitempty"`
	SentAt   string       `json:"sent_at"`
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func incDoc(is store.IncidentSummary, details bool) *incidentDoc {
	d := &incidentDoc{ID: is.ID, RuleID: is.RuleID, Title: is.Title, Severity: is.Severity.String(),
		Confidence: is.Confidence.String(), Status: string(is.Status), Opened: ts(is.Opened), LastSeen: ts(is.LastSeen),
		Findings: is.Findings, Source: is.Source}
	if details {
		s, a := is.Subject, is.RemoteAddr
		d.Subject, d.RemoteAddr = &s, &a
	}
	return d
}

// message is one rendered delivery.
type message struct {
	Type        string
	Body        []byte
	ContentType string
	Title       string // ntfy only
	Priority    int    // ntfy only, 1..5
	Tags        string // ntfy only
}

func priority(s detect.Severity) int {
	p := int(s)
	if p < 1 {
		p = 1
	}
	if p > 5 {
		p = 5
	}
	return p
}

var verbs = map[string]string{TypeOpened: "opened", TypeEscalated: "escalated", TypeReopened: "reopened"}

func renderIncident(f Format, typ string, is store.IncidentSummary, details bool, sent time.Time) (message, error) {
	if f == FormatNtfy {
		var b strings.Builder
		fmt.Fprintf(&b, "Incident %d %s: %s\n", is.ID, verbs[typ], oneLine(is.Title))
		fmt.Fprintf(&b, "Severity %s, confidence %s, status %s, findings %d", is.Severity, is.Confidence, is.Status, is.Findings)
		if is.Source != "" {
			fmt.Fprintf(&b, ", source %s", is.Source)
		}
		if details {
			if is.Subject != "" {
				fmt.Fprintf(&b, "\nSubject: %s", oneLine(is.Subject))
			}
			if is.RemoteAddr != "" {
				fmt.Fprintf(&b, "\nAddress: %s", oneLine(is.RemoteAddr))
			}
		}
		tags := "warning"
		if is.Severity >= detect.SevHigh {
			tags = "rotating_light"
		}
		return message{Type: typ, Body: []byte(b.String()), ContentType: "text/plain; charset=utf-8",
			Title: "Security Goblin: incident " + verbs[typ], Priority: priority(is.Severity), Tags: tags}, nil
	}
	body, err := json.Marshal(document{API: "v1", Type: typ, Incident: incDoc(is, details), SentAt: ts(sent)})
	if err != nil {
		return message{}, err
	}
	return message{Type: typ, Body: body, ContentType: "application/json"}, nil
}

func renderSummary(f Format, s summaryDoc, sent time.Time) (message, error) {
	if f == FormatNtfy {
		var b strings.Builder
		fmt.Fprintf(&b, "%d incident events (opened %d, escalated %d, reopened %d); highest severity %s",
			s.Events, s.Opened, s.Escalated, s.Reopened, s.MaxSeverity)
		if s.Truncated {
			b.WriteString("; more were collapsed")
		}
		b.WriteString(". Open Security Goblin for details.")
		return message{Type: TypeSummary, Body: []byte(b.String()), ContentType: "text/plain; charset=utf-8",
			Title: "Security Goblin: incident summary", Priority: 4, Tags: "rotating_light"}, nil
	}
	body, err := json.Marshal(document{API: "v1", Type: TypeSummary, Summary: &s, SentAt: ts(sent)})
	if err != nil {
		return message{}, err
	}
	return message{Type: TypeSummary, Body: body, ContentType: "application/json"}, nil
}

func renderTest(f Format, sent time.Time) (message, error) {
	if f == FormatNtfy {
		return message{Type: TypeTest, Body: []byte("Test notification from Security Goblin."),
			ContentType: "text/plain; charset=utf-8", Title: "Security Goblin: test", Priority: 3, Tags: "white_check_mark"}, nil
	}
	body, err := json.Marshal(document{API: "v1", Type: TypeTest, SentAt: ts(sent)})
	if err != nil {
		return message{}, err
	}
	return message{Type: TypeTest, Body: body, ContentType: "application/json"}, nil
}

// oneLine drops control characters so a value cannot add lines to a text body.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s)
}

// deliveryID is deterministic per event so that a retried delivery carries
// the same X-SG-Delivery value and receivers can drop repeats.
func deliveryID(lineage string, parts ...string) string {
	h := sha256.New()
	h.Write([]byte("sg-notify-v1\x00" + lineage))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
