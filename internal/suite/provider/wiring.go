package provider

import (
	"errors"
	"net/http"
	"slices"
	"strings"
)

// What the wiring (cmd/aegis and internal/web) asks of the provider
// beyond the protocol: the routes it serves, for the live server's route
// inventory (10); whether a web UI request came over HTTPS (section 1);
// and the addresses AEGIS_SUITE_ALLOWED_HOSTS allows (section 2).

// ErrNotAllowed: AEGIS_SUITE_ALLOWED_HOSTS is set, and the address is not one
// of its addresses, compared exactly after normalising (3.1).
var ErrNotAllowed = errors.New("the address the other tool will use must be one of AEGIS_SUITE_ALLOWED_HOSTS, exactly (scheme, host and port)")

// RouteInfo is one suite route: its one method and its exact path.
type RouteInfo struct{ Method, Path string }

// Routes lists every route the suite guard serves, sorted by path: the
// pairing routes, the signed routes and the views. The live server's route
// inventory walks exactly these, so a route registered here without a row
// there fails it.
func (p *Provider) Routes() []RouteInfo {
	st := p.state()
	out := make([]RouteInfo, 0, len(st.routes))
	for path, rt := range st.routes {
		out = append(out, RouteInfo{Method: rt.method, Path: path})
	}
	slices.SortFunc(out, func(a, b RouteInfo) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// SecureUI reports whether a web UI request reached this tool over HTTPS
// (section 1): TLS on this connection from a peer that sends no
// forwarding header, or a trusted proxy whose every X-Forwarded-Proto
// value says https (also over TLS, as a re-encrypting proxy may have
// taken plain HTTP). A proxy Security Goblin does not trust never counts, whatever
// it says, even over TLS. There is no loopback exception, and
// AEGIS_ALLOW_HTTP never applies. The pairing pages ask it before they
// open a window, show the check words or Allow.
func (p *Provider) SecureUI(r *http.Request) bool {
	return r != nil && p.state().effectiveHTTPS(r)
}

// Addresses are AEGIS_SUITE_ALLOWED_HOSTS's addresses, normalised (3.1), in
// the order given, the first being the default; nil when it is unset.
func (p *Provider) Addresses() []string {
	return slices.Clone(p.state().allowed)
}

// normalizeAllowed normalises the allowed addresses, each once, keeping
// their order; any address that does not normalise refuses them all.
func normalizeAllowed(list []string) ([]string, error) {
	var out []string
	for _, a := range list {
		n, err := normalizeAddress(strings.TrimSpace(a))
		if err != nil {
			return nil, ErrAddressSet
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out, nil
}

// Claims reports whether the suite guard claims r (4.1): its raw target
// or the path the router matches starts with /api/suite. The server asks
// it to give a claimed request secure's headers.
func Claims(r *http.Request) bool { return claims(r) }
