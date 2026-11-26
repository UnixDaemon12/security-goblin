// Package proxmox parses Proxmox VE log lines into normalized events.
//
// It provides three parsers, each safe for concurrent use and free of mutable
// state:
//
//   - proxmox.auth: pvedaemon/pveproxy sign-in results.
//   - proxmox.access: user, group, role, ACL, realm, token, password and TFA
//     changes.
//   - proxmox.tasks: task start/end lines carrying a UPID, the task index
//     line format, and "update VM/CT" configuration lines.
//
// Format provenance. Each format is labeled in its doc comment as one of:
//
//   - VERIFIED-PUBLIC: matches a format widely published for Proxmox VE (for
//     example in common fail2ban filters or the pve-common UPID decoder) as
//     known to the author. Not replayed from a live node in this lane.
//   - BELIEVED: the author's best knowledge of a real Proxmox format, with
//     some uncertainty about details. Events carry attr format=believed.
//   - INFERRED: a plausible shape that may not be emitted by stock Proxmox VE
//     at all. Events carry attr format=inferred so detections and analysts can
//     weigh them.
//
// Anything not recognised is returned as parse.Unsupported, never guessed.
//
// What is NOT guaranteed: the claimed host, app and user names are copied from
// the log line and are untrusted claims; a parsed event does not prove the
// action happened, and the absence of events does not prove the absence of
// activity. Parsed string fields are substrings of the record body, so an
// event keeps up to parse.MaxBody bytes of its record alive until released.
package proxmox

import (
	"strings"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/parse"
)

// Version of every parser in this package. Bump on any output change.
const parserVersion = 1

// maxUserID bounds a Proxmox user id ("user@realm" or "user@realm!token").
// Proxmox limits user names to 64 and realms to 32 characters; token ids add
// up to 64 more. 128 also equals event.MaxTextLen.
const maxUserID = event.MaxTextLen

// trimPID removes a trailing "[pid]" from a syslog tag such as "pvedaemon[12]".
func trimPID(s string) string {
	if n := len(s); n > 0 && s[n-1] == ']' {
		if i := strings.IndexByte(s, '['); i >= 0 {
			return s[:i]
		}
	}
	return s
}

// isPVEApp reports whether app is a Proxmox VE daemon name this package
// accepts. The tag is an untrusted claim; it only narrows matching.
func isPVEApp(app string) bool {
	switch app {
	case "pvedaemon", "pveproxy", "pvescheduler", "pvestatd", "pvesh", "pve-ssh",
		"pve-ha-lrm", "pve-ha-crm":
		return true
	}
	return false
}

// message returns the effective app tag and the message text. When the
// record carries no app tag (for example HTTP ingest of raw lines), a leading
// "pvedaemon[123]: " style prefix is recognised and removed. appOK is false
// when the record names an app that is not a Proxmox daemon.
func message(rec *parse.Record) (app, msg string, appOK bool) {
	msg = string(rec.Body)
	app = trimPID(rec.App)
	if app != "" {
		return app, msg, isPVEApp(app)
	}
	if i := strings.Index(msg, ": "); i > 0 && i <= 48 {
		if cand := trimPID(msg[:i]); isPVEApp(cand) {
			return cand, msg[i+2:], true
		}
	}
	return "", msg, true
}

// validUserID accepts a Proxmox user id: 3..128 printable ASCII bytes with
// no whitespace, quotes, angle brackets, colon, slash or backslash, and an '@'
// that is neither first nor last. Token ids ("user@realm!name") pass.
// It does not check that the realm exists.
func validUserID(s string) bool {
	if len(s) < 3 || len(s) > maxUserID {
		return false
	}
	at := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case ':', '/', '\\', '\'', '"', '<', '>', '`':
			return false
		case '@':
			if at < 0 {
				at = i
			}
		}
	}
	return at > 0 && at < len(s)-1
}

// actorPrefix splits a leading "<user@realm> " worker context from msg.
// present reports whether a '<' prefix was seen; ok is false when it was seen
// but is not a valid user id.
func actorPrefix(msg string) (actor, rest string, present, ok bool) {
	if len(msg) == 0 || msg[0] != '<' {
		return "", msg, false, true
	}
	limit := len(msg)
	if limit > maxUserID+2 {
		limit = maxUserID + 2
	}
	j := strings.IndexByte(msg[:limit], '>')
	if j < 1 || j+1 >= len(msg) || msg[j+1] != ' ' {
		return "", msg, true, false
	}
	if !validUserID(msg[1:j]) {
		// Return the text after "> " so callers can still recognise their
		// format and report Malformed rather than Unsupported.
		return "", msg[j+2:], true, false
	}
	return msg[1:j], msg[j+2:], true, true
}

// isDigits reports whether s is 1..max ASCII digits.
func isDigits(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// containsFold reports whether s contains the lowercase ASCII string
// lowerSub, ignoring ASCII case. It is O(len(s)*len(lowerSub)) and is only
// used on bounded fields.
func containsFold(s, lowerSub string) bool {
	n := len(lowerSub)
	for i := 0; i+n <= len(s); i++ {
		match := true
		for k := 0; k < n; k++ {
			c := s[i+k]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != lowerSub[k] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// Parsers returns every parser in this package in the recommended chain
// order: auth, access, tasks. Each recognises disjoint line shapes, so the
// order only matters for counting.
func Parsers() []parse.Parser { return []parse.Parser{Auth{}, Access{}, Tasks{}} }
