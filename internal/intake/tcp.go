package intake

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// TCP listener defaults.
const (
	DefaultMaxConns          = 256
	DefaultMaxConnsPerSource = 16
	DefaultIdleTimeout       = 60 * time.Second
	DefaultHandshakeTimeout  = 10 * time.Second
	// DefaultMaxPendingPerPeer bounds syslog-tls connections from one peer
	// (IPv6 by its /64) that have not finished the handshake.
	DefaultMaxPendingPerPeer = 4
)

// TCPConfig configures a syslog TCP or TLS listener.
type TCPConfig struct {
	Common
	Addr string // e.g. "127.0.0.1:6514"; port 0 in tests
	// TLS, when non-nil, makes this a syslog-tls listener. It must carry a
	// server certificate. MinVersion is raised to TLS 1.2 if lower. If
	// ClientAuth is NoClientCert it becomes VerifyClientCertIfGiven when
	// ClientCAs is set and RequestClientCert otherwise; client certificates
	// are then checked against the per-source SHA-256 pins of the leaf DER.
	TLS               *tls.Config
	MaxConns          int           // total open connections (incl. handshakes); default 256
	MaxConnsPerSource int           // per attributed source; default 16
	IdleTimeout       time.Duration // max time to receive one complete frame; default 60s
	HandshakeTimeout  time.Duration // TLS handshake limit; default 10s
	// MaxPendingPerPeer bounds syslog-tls connections from one peer address
	// (IPv6 by its /64) still in the handshake; default 4. All pending
	// handshakes together may hold at most half of MaxConns.
	MaxPendingPerPeer int
}

// TCPListener accepts syslog over TCP (source type syslog-tcp) or TLS
// (syslog-tls) with RFC 6587 framing (see Framer).
//
// Attribution happens once per connection, at accept time for TCP and right
// after the handshake for TLS: the peer address must be on an allow-list of
// a source of the listener's type, and for a source with a certificate pin
// the client's leaf certificate SHA-256 must match. Unattributable
// connections are counted CountRefused with source "" and closed.
// Connections beyond MaxConns, or beyond MaxConnsPerSource for one source,
// are closed and counted CountRefused. For syslog-tls, where attribution
// waits for the handshake, connections not yet attributed are also limited
// to MaxPendingPerPeer per peer address (IPv6 by its /64) and to half of
// MaxConns in total, so stalled handshakes cannot take every slot from
// pinned senders; beyond that they are closed and counted CountRefused with
// source "".
//
// Each frame must arrive completely within IdleTimeout of the previous frame
// finishing, so a slow sender cannot hold a connection open by trickling
// bytes. The same deadline bounds writes (a TLS 1.3 key update reply is
// written during a read), so a peer that never reads cannot pin a slot. An octet-counted frame over MaxFrame closes the connection
// (CountOversize); garbage that cannot be framed is read as LF lines.
//
// What is NOT guaranteed: plain TCP attribution is by address only (no
// authenticity beyond what the network provides), and plain TCP (like UDP)
// carries the logs in clear text. Many hosts inside an allowed range can
// still fill the handshake budget together and delay new syslog-tls
// connections (connections already attributed keep their slots).
//
// Configuration changes: every Routes.Store re-checks the open connections
// at once (pin, allow-list, enabled source, and the most specific match).
// A connection that no longer attributes to the same source is closed and
// counted CountRefused against the source it had. Each frame is also
// re-checked against the live table before it is handed on, so no frame
// read after the change is accepted from such a connection.
type TCPListener struct {
	base
	ln        net.Listener
	typ       store.SourceType
	tlsConf   *tls.Config
	maxConns  int
	perSource int
	idle      time.Duration
	handshake time.Duration
	perPeer   int // pending handshakes per peer (TLS only)
	maxPend   int // pending handshakes in total (TLS only)

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]*connInfo
	bySrc  map[string]int
	pend   map[netip.Addr]int // TLS connections not yet attributed, by peerKey
	npend  int
	wg     sync.WaitGroup
	ran    atomic.Bool
}

// NewTCPListener validates cfg and binds the listening socket.
func NewTCPListener(cfg TCPConfig) (*TCPListener, error) {
	b, err := newBase(cfg.Common)
	if err != nil {
		return nil, err
	}
	l := &TCPListener{
		base: b, typ: store.SourceSyslogTCP,
		maxConns: cfg.MaxConns, perSource: cfg.MaxConnsPerSource,
		idle: cfg.IdleTimeout, handshake: cfg.HandshakeTimeout, perPeer: cfg.MaxPendingPerPeer,
		conns: make(map[net.Conn]*connInfo), bySrc: make(map[string]int), pend: make(map[netip.Addr]int),
	}
	if l.maxConns <= 0 {
		l.maxConns = DefaultMaxConns
	}
	if l.perSource <= 0 {
		l.perSource = DefaultMaxConnsPerSource
	}
	if l.idle <= 0 {
		l.idle = DefaultIdleTimeout
	}
	if l.handshake <= 0 {
		l.handshake = DefaultHandshakeTimeout
	}
	if l.perPeer <= 0 {
		l.perPeer = DefaultMaxPendingPerPeer
	}
	l.maxPend = max(l.maxConns/2, 1)
	if cfg.TLS != nil {
		c := cfg.TLS.Clone()
		if len(c.Certificates) == 0 && c.GetCertificate == nil && c.GetConfigForClient == nil {
			return nil, errConfig
		}
		if c.MinVersion < tls.VersionTLS12 {
			c.MinVersion = tls.VersionTLS12
		}
		if c.ClientAuth == tls.NoClientCert {
			if c.ClientCAs != nil {
				c.ClientAuth = tls.VerifyClientCertIfGiven
			} else {
				c.ClientAuth = tls.RequestClientCert
			}
		}
		l.tlsConf, l.typ = c, store.SourceSyslogTLS
	}
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, err
	}
	l.ln = ln
	return l, nil
}

// connInfo is what a connection was attributed with. peer is set at accept;
// pin and src are set under TCPListener.mu once attributed (src "" before).
type connInfo struct {
	peer netip.Addr
	pin  *[32]byte
	src  string
	cut  atomic.Bool // set once when a re-check cuts it (counted once)
}

// Addr returns the bound local address.
func (l *TCPListener) Addr() net.Addr { return l.ln.Addr() }

// Close stops accepting and closes open connections. Run also does this
// when ctx is cancelled.
func (l *TCPListener) Close() error {
	err := l.ln.Close()
	l.closeAll()
	return err
}

// Run accepts connections until ctx is cancelled, then closes the listener
// and every connection, waits for their goroutines, and returns nil.
func (l *TCPListener) Run(ctx context.Context) error {
	if !l.ran.CompareAndSwap(false, true) {
		return errRunTwice
	}
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	done := make(chan struct{})
	l.wg.Add(1)
	go l.watchRoutes(done)
	defer func() {
		stop()
		_ = l.Close()
		close(done)
		l.wg.Wait()
	}()
	backoff := time.Duration(0)
	for {
		c, err := l.ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			backoff = min(max(backoff*2, 5*time.Millisecond), time.Second)
			t := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil
			case <-t.C:
			}
			continue
		}
		backoff = 0
		l.accept(ctx, c)
	}
}

func (l *TCPListener) accept(ctx context.Context, c net.Conn) {
	key, pending := peerKey(peerAddr(c)), l.tlsConf != nil
	l.mu.Lock()
	if l.closed || len(l.conns) >= l.maxConns ||
		(pending && (l.npend >= l.maxPend || l.pend[key] >= l.perPeer)) {
		l.mu.Unlock()
		_ = c.Close()
		l.counter.Count("", CountRefused)
		return
	}
	info := &connInfo{peer: peerAddr(c)}
	l.conns[c] = info
	if pending {
		l.pend[key]++
		l.npend++
	}
	l.wg.Add(1)
	l.mu.Unlock()
	go l.serve(ctx, c, info, key, pending)
}

// watchRoutes re-checks open connections on every Routes.Store until done
// is closed.
func (l *TCPListener) watchRoutes(done <-chan struct{}) {
	defer l.wg.Done()
	for {
		ch := l.routes.changed()
		select {
		case <-done:
			return
		case <-ch:
			l.recheck()
		}
	}
}

// recheck closes every attributed connection that the live table no longer
// attributes to the same source. Loading the table under l.mu orders it
// with attribution in serve, which also loads under l.mu.
func (l *TCPListener) recheck() {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.routes.Load()
	for c, info := range l.conns {
		if info.src == "" {
			continue
		}
		if id, ok := t.ByPeer(l.typ, info.peer, info.pin); ok && id == info.src {
			continue
		}
		l.cut(info)
		_ = c.Close()
	}
}

// cut counts a re-check refusal once per connection.
func (l *TCPListener) cut(info *connInfo) {
	if info.cut.CompareAndSwap(false, true) {
		l.counter.Count(info.src, CountRefused)
	}
}

// frameDeadline bounds the next frame: reads and writes alike.
func (l *TCPListener) frameDeadline(c net.Conn) error {
	return c.SetDeadline(time.Now().Add(l.idle))
}

// peerKey is the address pending handshakes count against: IPv6 by its
// /64, since one host usually holds a whole /64.
func peerKey(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}

// donePending releases a pending-handshake slot taken by accept.
func (l *TCPListener) donePending(key netip.Addr) {
	l.mu.Lock()
	if l.pend[key]--; l.pend[key] <= 0 {
		delete(l.pend, key)
	}
	l.npend--
	l.mu.Unlock()
}

func (l *TCPListener) closeAll() {
	l.mu.Lock()
	l.closed = true
	for c := range l.conns {
		_ = c.Close()
	}
	l.mu.Unlock()
}

func (l *TCPListener) release(c net.Conn, src string) {
	_ = c.Close()
	l.mu.Lock()
	delete(l.conns, c)
	if src != "" {
		if l.bySrc[src]--; l.bySrc[src] <= 0 {
			delete(l.bySrc, src)
		}
	}
	l.mu.Unlock()
	l.wg.Done()
}

func peerAddr(c net.Conn) netip.Addr {
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return ta.AddrPort().Addr()
	}
	return netip.Addr{}
}

func (l *TCPListener) serve(ctx context.Context, raw net.Conn, info *connInfo, key netip.Addr, pending bool) {
	src := ""
	defer func() {
		if pending {
			l.donePending(key)
		}
		l.release(raw, src)
	}()

	peer := info.peer
	var conn net.Conn = raw
	var pin *[32]byte
	if l.tlsConf != nil {
		if !l.routes.Load().anyPeerAllowed(l.typ, peer) {
			l.counter.Count("", CountRefused)
			return
		}
		tc := tls.Server(raw, l.tlsConf)
		_ = raw.SetDeadline(time.Now().Add(l.handshake))
		hctx, cancel := context.WithTimeout(ctx, l.handshake)
		err := tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			l.counter.Count("", CountRefused)
			return
		}
		_ = raw.SetDeadline(time.Time{})
		if certs := tc.ConnectionState().PeerCertificates; len(certs) > 0 {
			h := sha256.Sum256(certs[0].Raw)
			pin = &h
		}
		conn = tc
	}
	if pending {
		l.donePending(key)
		pending = false
	}
	l.mu.Lock()
	table := l.routes.Load()
	id, ok := table.ByPeer(l.typ, peer, pin)
	if !ok {
		l.mu.Unlock()
		l.counter.Count("", CountRefused)
		return
	}
	if l.bySrc[id] >= l.perSource {
		l.mu.Unlock()
		l.counter.Count(id, CountRefused)
		return
	}
	l.bySrc[id]++
	src = id
	info.pin, info.src = pin, id
	l.mu.Unlock()

	fr := NewFramer(conn, MaxFrame)
	for {
		if err := l.frameDeadline(conn); err != nil {
			return
		}
		frame, st, err := fr.Next()
		if len(frame) > 0 || st == FrameOversize {
			// Re-check against the live table before accepting anything
			// read after a configuration change (cheap when unchanged).
			if t := l.routes.Load(); t != table {
				if id, ok := t.ByPeer(l.typ, peer, pin); !ok || id != src {
					l.cut(info)
					return
				}
				table = t
			}
		}
		switch {
		case st == FrameOversize:
			l.counter.Count(src, CountOversize)
		case len(frame) > 0:
			l.emit(src, frame)
		}
		if err != nil {
			switch {
			case errors.Is(err, ErrFrameTooLarge):
				l.counter.Count(src, CountOversize)
			case errors.Is(err, io.ErrUnexpectedEOF):
				l.counter.Count(src, CountMalformedFrame)
			}
			return
		}
	}
}
