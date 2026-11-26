package provider

import (
	"net/http"
	"net/netip"
	"strings"
)

// peer is the connection's peer address, IPv4-mapped addresses as IPv4
// and without a zone; the zero Addr when RemoteAddr does not parse.
func peer(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap().WithZone("")
}

// clientAddr is the peer address, or the client a trusted proxy names:
// the right-to-left walk of internal/server's clientAddr (section 5), on
// every X-Forwarded-For line. The full address is kept, IPv6 included.
func (st *state) clientAddr(r *http.Request) netip.Addr {
	p := peer(r)
	if !p.IsValid() || !st.trusted(p) {
		return p
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return p
		}
		a = a.Unmap().WithZone("")
		if !st.trusted(a) {
			return a
		}
	}
	return p
}

// forwarded reports a header that proxies add.
func forwarded(r *http.Request) bool {
	h := r.Header
	return len(h.Values("Forwarded")) > 0 || len(h.Values("X-Forwarded-For")) > 0 || len(h.Values("X-Forwarded-Proto")) > 0
}

// behindProxy is 3.5's rule for tls_p: the peer is a trusted proxy and
// forwarding headers are present. A direct connection from a trusted
// address (a same-host tool on loopback) is not behind a proxy.
func (st *state) behindProxy(r *http.Request) bool {
	p := peer(r)
	return p.IsValid() && st.trusted(p) && forwarded(r)
}

// viaUntrusted reports forwarding headers from an untrusted peer: the
// pages say "via proxy addr (client unknown: add it to trusted proxies)"
// (section 5).
func (st *state) viaUntrusted(r *http.Request) bool {
	p := peer(r)
	return p.IsValid() && !st.trusted(p) && forwarded(r)
}

// effectiveHTTPS reports a request whose browser leg was HTTPS (section
// 1): directly, or through a trusted proxy that reports https. From a
// trusted proxy that sends X-Forwarded-Proto, every value must say https,
// also when the proxy reached this tool over TLS (a re-encrypting proxy
// may have taken the browser's plain HTTP); from a trusted peer that sends
// none, TLS on this connection. A peer Security Goblin does not trust counts only
// when it sends no forwarding header at all: one that does is a proxy
// whose browser leg is unknown, whatever it says, even over TLS. There is
// no loopback exception, and AEGIS_ALLOW_HTTP never applies: a same-host
// plain-HTTP proxy makes a remote request look local.
func (st *state) effectiveHTTPS(r *http.Request) bool {
	p := peer(r)
	if !p.IsValid() || !st.trusted(p) {
		return r.TLS != nil && !forwarded(r) && len(r.Header.Values("X-Forwarded-Host")) == 0
	}
	lines := r.Header.Values("X-Forwarded-Proto")
	if len(lines) == 0 {
		return r.TLS != nil
	}
	var vals []string
	for _, line := range lines {
		for _, v := range strings.Split(line, ",") {
			vals = append(vals, strings.TrimSpace(v))
		}
	}
	if len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		if !strings.EqualFold(v, "https") {
			return false
		}
	}
	return true
}

// effectiveHost is the browser's host: the last element of the last
// X-Forwarded-Host line from a trusted peer, or the Host header (4.2).
func (st *state) effectiveHost(r *http.Request) string {
	if p := peer(r); p.IsValid() && st.trusted(p) {
		if fh := r.Header.Values("X-Forwarded-Host"); len(fh) > 0 {
			parts := strings.Split(fh[len(fh)-1], ",")
			if h := strings.TrimSpace(parts[len(parts)-1]); h != "" {
				return h
			}
		}
	}
	return r.Host
}
