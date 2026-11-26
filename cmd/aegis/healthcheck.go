package main

// "aegis healthcheck": the container HEALTHCHECK and a probe for service
// managers. It asks the local listener for GET /healthz (liveness: the
// server is up) and exits 0 when the answer is 200 {"status":"ok"}, else 1.
//
// "aegis healthcheck --detection" asks GET /healthz/detection instead, which
// answers ok only while the detection engine reports ok; otherwise it exits 1
// and prints one fixed word (degraded, full or stopped). The Docker
// HEALTHCHECK keeps the liveness probe on purpose: restarting a container
// because storage is full frees nothing and drops the queued events.
//
// It reads only AEGIS_LISTEN and AEGIS_TLS_CERT_FILE (the public
// certificate, never the private key or the master key), sends no
// credentials, ignores proxy variables and connects only to this machine:
// loopback for a wildcard or loopback listener, otherwise the listener's own
// address after checking it belongs to a local interface.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/web"
)

// healthTimeout bounds the whole probe: connect, TLS, request and answer.
var healthTimeout = 3 * time.Second

// maxHealthCert bounds the certificate file read for TLS pinning.
const maxHealthCert = 1 << 20

func cmdHealthcheck(ctx context.Context, args []string, cio cliIO) error {
	path := "/healthz"
	switch {
	case len(args) == 1 && args[0] == "--detection":
		path = "/healthz/detection"
	case len(args) != 0:
		return errSubUsage
	}
	e := envFrom(cio.environ)
	listen := e.get(envListen)
	if listen == "" {
		listen = defaultListen
	}
	if err := checkAddr(envListen, listen); err != nil {
		return err
	}
	target, err := healthTarget(listen, localAddrs)
	if err != nil {
		return err
	}
	var pin []byte
	if cert := e.get(envTLSCert); cert != "" {
		if pin, err = certSPKI(cert); err != nil {
			return err
		}
	}
	var token string
	if path == "/healthz/detection" {
		dir, err := e.dataDir()
		if err != nil {
			return err
		}
		if token, err = web.ReadHealthToken(dir); err != nil {
			return errors.New("unhealthy: " + err.Error())
		}
	}
	if err := probeHealth(ctx, target, path, pin, token); err != nil {
		return err
	}
	if path != "/healthz" {
		_, err = fmt.Fprintln(cio.out, "healthy: detection ok")
		return err
	}
	_, err = fmt.Fprintln(cio.out, "healthy")
	return err
}

// detectionAnswer reads a /healthz/detection body: one of the fixed words,
// or "" for anything else.
func detectionAnswer(body []byte) string {
	for _, w := range []string{"ok", "degraded", "full", "stopped"} {
		if strings.TrimSpace(string(body)) == `{"status":"`+w+`"}` {
			return w
		}
	}
	return ""
}

// localAddrs lists this machine's interface addresses.
func localAddrs() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(as))
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out, nil
}

// healthTarget turns a listen address into the host:port to probe. A
// wildcard or "localhost" becomes loopback of the same family; a specific
// address must be loopback or one of this machine's own addresses, so the
// probe can never leave the host.
func healthTarget(listen string, local func() ([]netip.Addr, error)) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", errors.New(envListen + " must be host:port")
	}
	if port == "0" {
		return "", errors.New(envListen + " uses port 0; there is no fixed port to probe")
	}
	switch host {
	case "", "localhost", "0.0.0.0":
		return net.JoinHostPort("127.0.0.1", port), nil
	case "::":
		return net.JoinHostPort("::1", port), nil
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "", errors.New(envListen + " must use an IP address")
	}
	a = a.Unmap()
	if a.IsUnspecified() {
		if a.Is4() {
			return net.JoinHostPort("127.0.0.1", port), nil
		}
		return net.JoinHostPort("::1", port), nil
	}
	if a.IsLoopback() {
		return net.JoinHostPort(a.String(), port), nil
	}
	if a.Zone() != "" {
		return "", errors.New(envListen + " uses a zoned address; the health check probes only loopback or this machine's own addresses")
	}
	addrs, err := local()
	if err != nil {
		return "", errors.New("cannot list this machine's addresses")
	}
	for _, l := range addrs {
		if l == a {
			return net.JoinHostPort(a.String(), port), nil
		}
	}
	return "", errors.New(envListen + " is not an address of this machine; the health check does not probe other hosts")
}

// certSPKI reads the first certificate of a PEM file and returns its
// SubjectPublicKeyInfo. Only CERTIFICATE blocks are looked at.
func certSPKI(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read " + envTLSCert)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxHealthCert+1))
	if err != nil || len(b) > maxHealthCert {
		return nil, errors.New("cannot read " + envTLSCert)
	}
	for len(b) > 0 {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			break
		}
		return c.RawSubjectPublicKeyInfo, nil
	}
	return nil, errors.New(envTLSCert + " holds no certificate")
}

// probeHealth sends GET path (/healthz or /healthz/detection) to target.
// With pin set it speaks TLS and accepts only a server whose leaf
// certificate carries that public key: the name in the certificate cannot
// match a loopback address, so the key of the configured certificate is
// what is checked.
func probeHealth(ctx context.Context, target, path string, pin []byte, token string) error {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	scheme := "http"
	tr := &http.Transport{
		Proxy:                  nil, // never a proxy from the environment
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 8 << 10,
		DialContext:            (&net.Dialer{Timeout: healthTimeout}).DialContext,
		TLSHandshakeTimeout:    healthTimeout,
	}
	if pin != nil {
		scheme = "https"
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			// The chain and name are not verifiable for a loopback address;
			// VerifyConnection pins the configured certificate's key instead.
			InsecureSkipVerify: true, //nolint:gosec // replaced by the key pin below
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].RawSubjectPublicKeyInfo, pin) {
					return errors.New("the listener's certificate is not the configured one")
				}
				return nil
			},
		}
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: healthTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+target+path, nil)
	if err != nil {
		return errors.New("cannot build the health request")
	}
	req.Header.Set("User-Agent", "aegis-healthcheck")
	if token != "" {
		req.Header.Set(web.HealthTokenHeader, token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return errors.New("unhealthy: no answer from " + target + " (" + healthErrClass(err) + ")")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	if path == "/healthz/detection" {
		switch w := detectionAnswer(body); {
		case resp.StatusCode == http.StatusOK && w == "ok":
			return nil
		case resp.StatusCode == http.StatusServiceUnavailable && w != "" && w != "ok":
			return errors.New("unhealthy: detection " + w)
		case resp.StatusCode == http.StatusNotFound:
			return fmt.Errorf("unhealthy: %s refused the detection check (HTTP 404: an older server, or the request did not come from this machine)", target)
		}
		return fmt.Errorf("unhealthy: %s answered HTTP %d", target, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != `{"status":"ok"}` {
		return fmt.Errorf("unhealthy: %s answered HTTP %d", target, resp.StatusCode)
	}
	return nil
}

// healthErrClass names a probe failure without echoing peer data.
func healthErrClass(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case strings.Contains(err.Error(), "certificate is not the configured one"):
		return "certificate mismatch"
	case strings.Contains(err.Error(), "connection refused"):
		return "connection refused"
	case strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "TLS"):
		return "TLS failure"
	}
	return "connection failed"
}
