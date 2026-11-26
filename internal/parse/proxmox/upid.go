package proxmox

// UPID is a decoded Proxmox VE task id:
//
//	UPID:<node>:<pid>:<pstart>:<starttime>:<type>:<id>:<user>:
//
// VERIFIED-PUBLIC: the field layout and widths follow the pve-common
// PVE::Tools upid_decode pattern as known to the author: node is a hostname
// label, pid is 8 hex digits, pstart 8 or 9 hex digits, starttime 8 hex
// digits, type non-empty, id possibly empty, user non-empty, all without ':'
// or whitespace. Proxmox Backup Server UPIDs (which carry an extra field) are
// deliberately not accepted.
//
// Stricter than upstream, by design: type is limited to [A-Za-z0-9_.-]{1,32},
// id to 0..64 printable ASCII bytes, and user must pass validUserID. A UPID
// outside these bounds is rejected rather than truncated.
//
// Not guaranteed: that the node, process or task exists, or that the times
// are correct. String fields are substrings of the input.
type UPID struct {
	Node      string
	PID       uint32
	PStart    uint64
	StartTime uint32
	Type      string
	ID        string
	User      string
}

const (
	maxNodeLen     = 63
	maxTaskTypeLen = 32
	maxTaskIDLen   = 64
)

// ParseUPID decodes a UPID at the start of s. It returns the UPID, the number
// of bytes consumed (through the trailing ':'), and ok. The byte after the
// UPID, if any, must be a space; otherwise ok is false. It never allocates
// and never panics.
func ParseUPID(s string) (u UPID, n int, ok bool) {
	const prefix = "UPID:"
	if len(s) < len(prefix) || s[:len(prefix)] != prefix {
		return UPID{}, 0, false
	}
	i := len(prefix)

	// node: [A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?
	start := i
	for i < len(s) && s[i] != ':' {
		c := s[i]
		if !(isAlnum(c) || c == '-') || i-start >= maxNodeLen {
			return UPID{}, 0, false
		}
		i++
	}
	if i == start || i >= len(s) || s[start] == '-' || s[i-1] == '-' {
		return UPID{}, 0, false
	}
	u.Node = s[start:i]
	i++

	var v uint64
	var good bool
	if v, i, good = hexField(s, i, 8, 8); !good {
		return UPID{}, 0, false
	}
	u.PID = uint32(v)
	if v, i, good = hexField(s, i, 8, 9); !good {
		return UPID{}, 0, false
	}
	u.PStart = v
	if v, i, good = hexField(s, i, 8, 8); !good {
		return UPID{}, 0, false
	}
	u.StartTime = uint32(v)

	// type
	start = i
	for i < len(s) && s[i] != ':' {
		c := s[i]
		if !(isAlnum(c) || c == '_' || c == '.' || c == '-') || i-start >= maxTaskTypeLen {
			return UPID{}, 0, false
		}
		i++
	}
	if i == start || i >= len(s) {
		return UPID{}, 0, false
	}
	u.Type = s[start:i]
	i++

	// id (may be empty)
	start = i
	for i < len(s) && s[i] != ':' {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || i-start >= maxTaskIDLen {
			return UPID{}, 0, false
		}
		i++
	}
	if i >= len(s) {
		return UPID{}, 0, false
	}
	u.ID = s[start:i]
	i++

	// user
	start = i
	for i < len(s) && s[i] != ':' {
		if i-start >= maxUserID {
			return UPID{}, 0, false
		}
		i++
	}
	if i >= len(s) || !validUserID(s[start:i]) {
		return UPID{}, 0, false
	}
	u.User = s[start:i]
	i++ // trailing ':'

	if i < len(s) && s[i] != ' ' {
		return UPID{}, 0, false
	}
	return u, i, true
}

// hexField reads min..max hex digits at s[i:] followed by ':' and returns the
// value and the index after the ':'.
func hexField(s string, i, min, max int) (uint64, int, bool) {
	var v uint64
	start := i
	for i < len(s) && s[i] != ':' {
		if i-start >= max {
			return 0, 0, false
		}
		d, ok := hexDigit(s[i])
		if !ok {
			return 0, 0, false
		}
		v = v<<4 | uint64(d)
		i++
	}
	if i-start < min || i >= len(s) {
		return 0, 0, false
	}
	return v, i + 1, true
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
