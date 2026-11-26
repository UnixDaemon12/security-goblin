package kit

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// NormalizeAuthority gives the normalised scheme://host:port of 3.1 for a
// scheme and a host[:port] as a URL, a Host header or the last
// X-Forwarded-Host element carries it:
//   - the scheme is http or https (any case in, lowercase out);
//   - the port is always written out, 443 or 80 when absent; a port is 1 to
//     65535 in decimal without leading zeros;
//   - a hostname is ASCII letters, digits, hyphens and underscores in
//     dot-separated labels of 1 to 63 characters (no hyphen first or last),
//     at most 253 characters, lowercased, with one trailing dot stripped;
//     non-ASCII is refused (the admin enters the A-label);
//   - a host whose last label is all digits or 0x-hex is an IPv4 literal,
//     and must be four dotted decimal parts, 0 to 255, with no leading
//     zeros; every other numeric form is refused;
//   - an IPv6 literal is bracketed, written in RFC 5952 form; a zone and an
//     IPv4-mapped address are refused.
//
// Anything else (user info, a path, a query, white space) is malformed.
func NormalizeAuthority(scheme, hostport string) (string, error) {
	scheme = asciiLower(scheme)
	var defPort string
	switch scheme {
	case "https":
		defPort = "443"
	case "http":
		defPort = "80"
	default:
		return "", malformed("the scheme is not http or https")
	}
	host, port, err := splitHostPort(hostport)
	if err != nil {
		return "", err
	}
	if port == "" {
		port = defPort
	} else if !canonicalPort(port) {
		return "", malformed("the port is not 1 to 65535 in canonical decimal")
	}
	if strings.HasPrefix(host, "[") {
		h, err := normalizeIPv6(host[1 : len(host)-1])
		if err != nil {
			return "", err
		}
		return scheme + "://[" + h + "]:" + port, nil
	}
	h, err := normalizeHostname(host)
	if err != nil {
		return "", err
	}
	return scheme + "://" + h + ":" + port, nil
}

// CheckAuthority reports whether s is already a normalised authority, as
// the start body and the window record carry it. A form NormalizeAuthority
// would change is malformed.
func CheckAuthority(s string) error {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return malformed("not scheme://host:port")
	}
	n, err := NormalizeAuthority(scheme, rest)
	if err != nil {
		return err
	}
	if n != s {
		return malformed("authority not in normalised form")
	}
	return nil
}

func splitHostPort(hp string) (host, port string, err error) {
	if hp == "" {
		return "", "", malformed("empty host")
	}
	if hp[0] == '[' {
		end := strings.IndexByte(hp, ']')
		if end < 0 {
			return "", "", malformed("unclosed IPv6 literal")
		}
		host, rest := hp[:end+1], hp[end+1:]
		switch {
		case rest == "":
			return host, "", nil
		case rest[0] == ':' && len(rest) > 1:
			return host, rest[1:], nil
		}
		return "", "", malformed("bytes after an IPv6 literal")
	}
	switch strings.Count(hp, ":") {
	case 0:
		return hp, "", nil
	case 1:
		host, port, _ := strings.Cut(hp, ":")
		if port == "" {
			return "", "", malformed("empty port")
		}
		return host, port, nil
	}
	return "", "", malformed("an IPv6 literal must be bracketed")
}

func canonicalPort(p string) bool {
	if len(p) == 0 || len(p) > 5 || p[0] == '0' || strings.Trim(p, "0123456789") != "" {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func normalizeIPv6(s string) (string, error) {
	if strings.ContainsRune(s, '%') {
		return "", malformed("an IPv6 zone is refused")
	}
	for i := range len(s) {
		if c := s[i]; !(c == ':' || c == '.' || isHex(c)) {
			return "", malformed("not an IPv6 literal")
		}
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is6() {
		return "", malformed("not an IPv6 literal")
	}
	if a.Is4In6() {
		// RFC 5952 writes it ::ffff:a.b.c.d and WHATWG URL ::ffff:xxxx:xxxx.
		return "", malformed("an IPv4-mapped address is refused: use the IPv4 form")
	}
	return a.String(), nil
}

func normalizeHostname(h string) (string, error) {
	h = asciiLower(h)
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return "", malformed("a hostname is 1 to 253 characters")
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if err := checkHostLabel(l); err != nil {
			return "", err
		}
	}
	if numericLabel(labels[len(labels)-1]) && !canonicalIPv4(labels) {
		return "", malformed("an IPv4 literal is four dotted decimal parts without leading zeros")
	}
	return h, nil
}

// checkHostLabel checks one lowercased hostname label: 1 to 63 ASCII
// letters, digits, hyphens and underscores, no hyphen first or last.
func checkHostLabel(l string) error {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return malformed("a hostname label is 1 to 63 characters, no hyphen first or last")
	}
	for i := range len(l) {
		if !hostnameByte(l[i]) {
			return malformed("a hostname is ASCII letters, digits, hyphens and underscores")
		}
	}
	return nil
}

func hostnameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// numericLabel reports whether a host's last label makes it an IPv4
// literal: all digits, or 0x and hex digits.
func numericLabel(l string) bool {
	return allDigits(l) || strings.HasPrefix(l, "0x") && strings.Trim(l[2:], "0123456789abcdef") == ""
}

func canonicalIPv4(parts []string) bool {
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if !allDigits(p) || len(p) > 3 || (len(p) > 1 && p[0] == '0') {
			return false
		}
		if n, _ := strconv.Atoi(p); n > 255 {
			return false
		}
	}
	return true
}

func allDigits(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Bundle limits (3.2).
const (
	MaxBundles    = 16
	MaxBundleName = 32
)

var errTooManyBundles = malformed("more than 16 bundles")

// CheckBundles checks requested bundle names for shape only (3.2): at most
// 16, each [a-z0-9-]{1,32}, sorted bytewise, no duplicates. A list that is
// not already sorted is refused, never sorted here.
func CheckBundles(names []string) error {
	if len(names) > MaxBundles {
		return errTooManyBundles
	}
	for i, n := range names {
		if !bundleName(n) {
			return malformed("a bundle name is [a-z0-9-]{1,32}")
		}
		if i > 0 && names[i-1] >= n {
			return malformed("bundles not sorted bytewise without duplicates")
		}
	}
	return nil
}

// JoinBundles is the bundles field: the checked names joined with "," (3.1).
func JoinBundles(names []string) (string, error) {
	if err := CheckBundles(names); err != nil {
		return "", err
	}
	return strings.Join(names, ","), nil
}

func bundleName(n string) bool {
	if len(n) == 0 || len(n) > MaxBundleName {
		return false
	}
	for i := range len(n) {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// BundleVersion is a granted bundle and the version of its field list.
type BundleVersion struct {
	Name    string
	Version uint64
}

// JoinBundleVersions is the bundles-with-versions field of 3.10 and 6.4:
// entries name=version, the version a number field, the entries sorted
// bytewise as whole strings and joined with ",". At most 16, no name
// twice.
func JoinBundleVersions(bv []BundleVersion) (string, error) {
	if len(bv) > MaxBundles {
		return "", errTooManyBundles
	}
	entries := make([]string, len(bv))
	seen := map[string]bool{}
	for i, b := range bv {
		if !bundleName(b.Name) || seen[b.Name] {
			return "", malformed("a bundle name is [a-z0-9-]{1,32}, once")
		}
		seen[b.Name] = true
		v, err := Num(b.Version)
		if err != nil {
			return "", err
		}
		entries[i] = b.Name + "=" + string(v)
	}
	slices.Sort(entries)
	return strings.Join(entries, ","), nil
}

// ParseBundleVersions reads the bundles-with-versions field strictly: it
// must be exactly what JoinBundleVersions writes.
func ParseBundleVersions(s string) ([]BundleVersion, error) {
	if s == "" {
		return nil, nil
	}
	entries := strings.Split(s, ",")
	if len(entries) > MaxBundles {
		return nil, errTooManyBundles
	}
	out := make([]BundleVersion, 0, len(entries))
	seen := map[string]bool{}
	for i, e := range entries {
		name, ver, ok := strings.Cut(e, "=")
		if !ok || !bundleName(name) || seen[name] {
			return nil, malformed("an entry is name=version, each name once")
		}
		if i > 0 && entries[i-1] >= e {
			return nil, malformed("entries not sorted bytewise")
		}
		seen[name] = true
		v, err := ParseNum([]byte(ver))
		if err != nil {
			return nil, err
		}
		out = append(out, BundleVersion{name, v})
	}
	return out, nil
}
