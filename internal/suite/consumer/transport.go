package consumer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
)

// splitAuthority gives a normalised authority's scheme and host (an IPv6
// literal without its brackets).
func splitAuthority(a string) (scheme, host, hostport string) {
	scheme, hostport, _ = strings.Cut(a, "://")
	host = hostport
	if i := strings.LastIndexByte(hostport, ':'); i >= 0 {
		host = hostport[:i]
	}
	return scheme, strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), hostport
}

// normalizeAddress reads "scheme://host[:port]" and normalises it (3.1).
func normalizeAddress(s string) (string, error) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(s), "://")
	if !ok {
		return "", ErrAddress
	}
	a, err := kit.NormalizeAuthority(scheme, rest)
	if err != nil {
		return "", ErrAddress
	}
	return a, nil
}

// plainEntryKind classifies a D2 entry: a loopback IP literal, or a
// single-label host name (letters, digits, '-' and '_', not all digits).
func plainEntryKind(host string) (loopback, single bool, err error) {
	h := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if a, err := netip.ParseAddr(h); err == nil {
		if a.Zone() == "" && a.Unmap().IsLoopback() {
			return true, false, nil
		}
		return false, false, ErrPlainHTTPEntry
	}
	if h == "" || len(h) > 63 || h != strings.ToLower(h) || strings.Trim(h, "0123456789") == "" ||
		h[0] == '-' || h[len(h)-1] == '-' {
		return false, false, ErrPlainHTTPEntry
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false, false, ErrPlainHTTPEntry
		}
	}
	return false, true, nil
}

// plainEntry finds the D2 entry for an http authority's host.
func (st *state) plainEntry(host string) (PlainHTTP, bool, bool) {
	for _, e := range st.cfg.PlainHTTP {
		eh := strings.TrimSuffix(strings.TrimPrefix(e.Host, "["), "]")
		if a, err := netip.ParseAddr(eh); err == nil {
			if b, err := netip.ParseAddr(host); err == nil && a.Unmap() == b.Unmap() {
				return e, false, true
			}
			continue
		}
		if eh == host {
			return e, true, true
		}
	}
	return PlainHTTP{}, false, false
}

// peerAllowed is D2's check of the connected peer: loopback, or for a
// single-label name an RFC 1918 or ULA address, inside the entry's CIDR
// when one is set.
func peerAllowed(ip netip.Addr, single bool, cidr netip.Prefix) bool {
	ip = ip.Unmap().WithZone("")
	if cidr.IsValid() && !cidr.Contains(ip) {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	return single && ip.IsPrivate()
}

// spkiOf is the TLS identity hash of a leaf certificate (3.5).
func spkiOf(cert *x509.Certificate) [32]byte { return sha256.Sum256(cert.RawSubjectPublicKeyInfo) }

// baseTransport is every suite transport's common part: no proxy from the
// environment, no compression, bounded headers and handshakes.
func baseTransport(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Transport {
	return &http.Transport{
		Proxy:                  nil, // suite links never go through an environment proxy
		DialContext:            dial,
		DisableCompression:     true,
		ForceAttemptHTTP2:      false,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  40 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		MaxIdleConns:           4,
		MaxIdleConnsPerHost:    2,
		IdleConnTimeout:        60 * time.Second,
		ExpectContinueTimeout:  time.Second,
	}
}

// dialerFor is the dialer of an authority: for http, D2's peer check on
// every connection, and a single-label name resolved as a rooted name.
func (st *state) dialerFor(authority string) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	scheme, host, _ := splitAuthority(authority)
	d := &net.Dialer{Timeout: 5 * time.Second}
	if scheme == "https" {
		return d.DialContext, nil
	}
	entry, single, ok := st.plainEntry(host)
	if !ok {
		return nil, ErrPlainHTTP
	}
	d.Control = func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !peerAllowed(ap.Addr(), single, entry.CIDR) {
			return ErrPeerAddress
		}
		return nil
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if single {
			if h, p, err := net.SplitHostPort(addr); err == nil && !strings.HasSuffix(h, ".") {
				addr = net.JoinHostPort(h+".", p)
			}
		}
		return d.DialContext(ctx, network, addr)
	}, nil
}

func (st *state) roots() (*x509.CertPool, error) {
	if st.cfg.RootCAs != nil {
		return st.cfg.RootCAs, nil
	}
	return x509.SystemCertPool()
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// pairingConn is the pairing transport's record of what the provider's
// TLS showed: the leaf's SPKI on the first handshake, whether it was
// CA-valid for the host, and whether a later handshake showed another key.
type pairingConn struct {
	mu      sync.Mutex
	seen    bool
	spki    [32]byte
	caValid bool
	changed bool
}

// pairingClient is a dedicated client for one pairing, closed afterwards
// (3.5). Over https it accepts any certificate and records the leaf, so
// the mode is decided after finish from the connection and tls_p.
func (st *state) pairingClient(authority string) (*http.Client, *pairingConn, error) {
	dial, err := st.dialerFor(authority)
	if err != nil {
		return nil, nil, err
	}
	tr := baseTransport(dial)
	pc := &pairingConn{}
	scheme, host, _ := splitAuthority(authority)
	if scheme == "https" {
		roots, err := st.roots()
		if err != nil {
			return nil, nil, ErrTLS
		}
		tr.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         host,
			InsecureSkipVerify: true, // replaced by VerifyConnection: the mode is decided after finish (3.5)
			ClientSessionCache: nil,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return ErrTLS
				}
				leaf := cs.PeerCertificates[0]
				inter := x509.NewCertPool()
				for _, c := range cs.PeerCertificates[1:] {
					inter.AddCert(c)
				}
				_, verr := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: host})
				spki := spkiOf(leaf)
				pc.mu.Lock()
				defer pc.mu.Unlock()
				if !pc.seen {
					pc.seen, pc.spki, pc.caValid = true, spki, verr == nil
				} else if pc.spki != spki || pc.caValid != (verr == nil) {
					pc.changed = true
					return ErrTLSChanged
				}
				return nil
			},
		}
	}
	return &http.Client{Transport: tr, CheckRedirect: noRedirect}, pc, nil
}

// decideMode is 3.5's rule after finish: the consumer fixes the mode from
// its own configuration and the connection; tls_p can never lower it.
func decideMode(authority string, pc *pairingConn, tlsP kit.TLSIdentity) (string, [32]byte, error) {
	scheme, _, _ := splitAuthority(authority)
	if scheme == "http" {
		if !tlsP.IsNone() {
			return "", [32]byte{}, ErrTLS
		}
		return ModeHTTP, [32]byte{}, nil
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if !pc.seen || pc.changed {
		return "", [32]byte{}, ErrTLSChanged
	}
	claimed, isSPKI := tlsP.SPKI()
	if pc.caValid {
		switch {
		case tlsP.IsBehindProxy():
			return ModeCA, [32]byte{}, nil
		case isSPKI && subtle.ConstantTimeCompare(claimed[:], pc.spki[:]) == 1:
			return ModeCA, [32]byte{}, nil
		}
		return "", [32]byte{}, ErrTLS
	}
	if isSPKI && subtle.ConstantTimeCompare(claimed[:], pc.spki[:]) == 1 {
		return ModePin, pc.spki, nil
	}
	return "", [32]byte{}, ErrTLS
}

// errPin marks a handshake refused for the pin.
var errPin = errors.New("pin mismatch")

// clientFor is a link's own client (3.5): CA mode validates every
// handshake against the roots, pin mode accepts exactly the pinned SPKI
// on every handshake (resumed ones included: VerifyConnection runs on
// each), http runs D2's peer check on every connection.
// Call with st.mu held.
func (st *state) clientFor(l *link) (*http.Client, error) {
	if cl := st.clients[l.pair]; cl != nil {
		return cl, nil
	}
	cl, err := st.newClient(l)
	if err != nil {
		return nil, err
	}
	st.clients[l.pair] = cl
	return cl, nil
}

// newClient builds a link's client; it reads only l and the config.
func (st *state) newClient(l *link) (*http.Client, error) {
	dial, err := st.dialerFor(l.authority)
	if err != nil {
		return nil, err
	}
	tr := baseTransport(dial)
	_, host, _ := splitAuthority(l.authority)
	switch l.mode {
	case ModeCA:
		roots, err := st.roots()
		if err != nil {
			return nil, ErrTLS
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: roots}
	case ModePin:
		pin := l.pin
		tr.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         host,
			InsecureSkipVerify: true, // pin mode: VerifyConnection accepts exactly the pinned SPKI (3.5)
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errPin
				}
				got := spkiOf(cs.PeerCertificates[0])
				if subtle.ConstantTimeCompare(got[:], pin[:]) != 1 {
					return errPin
				}
				return nil
			},
		}
	}
	return &http.Client{Transport: tr, CheckRedirect: noRedirect}, nil
}

// exchange sends one request and reads the answer to at most limit bytes:
// 3xx, Content-Encoding and over-limit bodies are classified failures
// read no further.
type answer struct {
	status      int
	contentType string
	header      string // Homelab-Response, or ""
	body        []byte
}

func exchange(ctx context.Context, cl *http.Client, method, url, contentType string, body []byte, hdr map[string]string, limit int) (answer, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return answer{}, ErrAddress
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "security-goblin-suite/1")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := cl.Do(req)
	if err != nil {
		if errors.Is(err, errPin) {
			return answer{}, ErrPinMismatch
		}
		if errors.Is(err, ErrPeerAddress) || errors.Is(err, ErrTLSChanged) {
			return answer{}, err
		}
		var unk x509.UnknownAuthorityError
		var host x509.HostnameError
		var inv x509.CertificateInvalidError
		if errors.As(err, &unk) || errors.As(err, &host) || errors.As(err, &inv) {
			return answer{}, ErrTLS
		}
		return answer{}, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return answer{}, ErrRedirect
	case len(resp.Header.Values("Content-Encoding")) > 0:
		return answer{}, ErrEncoding
	case resp.ContentLength > int64(limit):
		return answer{}, ErrTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return answer{}, err
	}
	if len(b) > limit {
		return answer{}, ErrTooLarge
	}
	return answer{status: resp.StatusCode, contentType: resp.Header.Get("Content-Type"),
		header: resp.Header.Get(kit.ResponseHeader), body: b}, nil
}

// unsignedError classifies an answer without a signature.
func unsignedError(a answer) error {
	switch a.status {
	case http.StatusUnauthorized:
		return ErrUnsigned
	case http.StatusNotFound:
		return ErrUnknownPath
	}
	return ErrUnexpected
}
