package notify

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
)

// MaxURLLen bounds the configured webhook URL.
const MaxURLLen = 2048

// ErrURL is returned (wrapped, with a fixed reason) for a webhook URL that is
// refused. Messages never echo the URL, since its path may carry a token or
// an ntfy topic.
var ErrURL = errors.New("webhook URL refused")

type urlError string

func (e urlError) Error() string { return ErrURL.Error() + ": " + string(e) }
func (e urlError) Unwrap() error { return ErrURL }

// cgnat is RFC 6598 shared address space (Tailscale and similar overlays).
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// privateSuffixes are names that only resolve inside a home network.
var privateSuffixes = []string{".home.arpa", ".lan", ".local", ".internal"}

// ValidateURL parses a webhook URL strictly. It accepts only absolute http or
// https URLs with a host, without user info or fragment, with printable ASCII
// only. Plain http is accepted only when allowHTTP is set AND the host is a
// loopback or private address, "localhost", a single-label name, or a name
// under a private suffix (.home.arpa, .lan, .local, .internal). Addresses that
// are never a webhook (unspecified, multicast, link-local, broadcast, the
// cloud metadata endpoints and their NAT64/6to4 forms; see neverDial) are
// refused outright. https to loopback and private addresses is allowed (a
// receiver on the same host or LAN).
//
// DNS rebinding: a name is checked here only by its text. The real guard is
// at connect time (dialControl), which checks every address the name
// resolved to, so a name that later resolves to a link-local or (in http
// mode) a public address is refused when dialled.
func ValidateURL(raw string, allowHTTP bool) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > MaxURLLen {
		return nil, urlError("length")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f || raw[i] == '\\' {
			return nil, urlError("characters")
		}
	}
	if strings.Contains(raw, "#") {
		return nil, urlError("fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, urlError("syntax")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, urlError("scheme")
	}
	if !strings.HasPrefix(raw, u.Scheme+"://") {
		return nil, urlError("scheme")
	}
	if u.Opaque != "" || u.Host == "" {
		return nil, urlError("host")
	}
	if u.User != nil {
		return nil, urlError("user info")
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, urlError("port")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || len(p) > 5 || (len(p) > 1 && p[0] == '0') {
			return nil, urlError("port")
		}
	}
	host := u.Hostname()
	private := false
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return nil, urlError("host")
		}
		a = a.Unmap()
		if neverDial(a) {
			return nil, urlError("address")
		}
		private = privateAddr(a)
		if a.Is6() && !strings.HasPrefix(u.Host, "[") {
			return nil, urlError("host")
		}
	} else {
		if strings.HasPrefix(u.Host, "[") {
			return nil, urlError("host")
		}
		name := strings.ToLower(host)
		if !validHostname(name) {
			return nil, urlError("host")
		}
		if trimmed := strings.TrimSuffix(name, "."); (trimmed == "localhost" || strings.HasSuffix(trimmed, ".localhost")) && !allowLoopback {
			return nil, urlError("address")
		}
		private = name == "localhost" || !strings.Contains(name, ".")
		for _, s := range privateSuffixes {
			if strings.HasSuffix(name, s) {
				private = true
			}
		}
		if p := u.Port(); p != "" {
			u.Host = name + ":" + p
		} else {
			u.Host = name
		}
	}
	if u.Scheme == "http" && (!allowHTTP || !private) {
		return nil, urlError("https required")
	}
	return u, nil
}

// validHostname accepts a lowercase DNS name: labels of [a-z0-9-], 1..63
// bytes, not starting or ending with '-', 253 bytes at most, no trailing dot.
// A last label that is all digits or 0x-hex is refused (resolvers may read
// such names as numeric addresses).
func validHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" {
		return false
	}
	if strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "" {
		return false
	}
	return true
}

// metadataAddrs are cloud instance-metadata endpoints outside 169.254/16
// (which is link-local and refused anyway): the AWS IPv6 endpoint and the
// Alibaba Cloud endpoint. Each is one address, so refusing them costs a
// homelab nothing (RC-ENG-5).
var metadataAddrs = [...]netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("100.100.100.200"),
}

// Prefixes that carry an IPv4 address inside an IPv6 one: NAT64 (the
// well-known /96 and the local-use /48 of RFC 8215) and 6to4. A packet to
// such an address can reach the embedded IPv4 address through a translator
// or relay.
var (
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local     = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour      = netip.MustParsePrefix("2002::/16")
	v4Compat       = netip.MustParsePrefix("::/96")
)

// embeddedV4 returns the IPv4 addresses an IPv6 address may carry (NAT64,
// 6to4, IPv4-compatible). IPv4-mapped addresses are unmapped by callers.
func embeddedV4(a netip.Addr) []netip.Addr {
	if !a.Is6() || a.Is4In6() {
		return nil
	}
	b := a.As16()
	last := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	switch {
	case nat64WellKnown.Contains(a):
		return []netip.Addr{last}
	case nat64Local.Contains(a):
		// The prefix length inside the /48 is the operator's choice: check
		// the /96 position and the /48 position (RFC 6052, octets 6-7 and
		// 9-10 around the reserved octet 8).
		return []netip.Addr{last, netip.AddrFrom4([4]byte{b[6], b[7], b[9], b[10]})}
	case sixToFour.Contains(a):
		return []netip.Addr{netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})}
	case v4Compat.Contains(a) && !a.IsUnspecified() && !a.IsLoopback():
		return []netip.Addr{last}
	}
	return nil
}

// neverDial reports addresses no webhook may use: unspecified, multicast,
// link-local (which holds 169.254.169.254) and broadcast addresses, the
// cloud metadata endpoints outside link-local, and any NAT64, 6to4 or
// IPv4-compatible form of one of these. This is a safety guarantee: no
// setting allows these addresses.
func neverDial(a netip.Addr) bool {
	if neverDialPlain(a) {
		return true
	}
	for _, v4 := range embeddedV4(a) {
		if neverDialPlain(v4) {
			return true
		}
	}
	return false
}

func neverDialPlain(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) ||
		(a.IsLoopback() && !allowLoopback) {
		return true
	}
	a = a.WithZone("")
	for _, m := range metadataAddrs {
		if a == m {
			return true
		}
	}
	return false
}

// privateAddr reports loopback, RFC 1918 / ULA and CGNAT addresses.
func privateAddr(a netip.Addr) bool {
	return a.IsLoopback() || a.IsPrivate() || cgnat.Contains(a)
}

var errDialRefused = errors.New("destination address refused")

// dialControl returns a net.Dialer Control hook that checks the resolved
// address of every connection attempt (the DNS-rebinding guard).
// requirePrivate is set for plain-http targets.
func dialControl(requirePrivate bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return errDialRefused
		}
		a, err := netip.ParseAddr(host)
		if err != nil {
			return errDialRefused
		}
		a = a.WithZone("").Unmap()
		if neverDial(a) || (requirePrivate && !privateAddr(a)) {
			return errDialRefused
		}
		return nil
	}
}
