package intake

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// UDPConfig configures a syslog UDP listener.
type UDPConfig struct {
	Common
	Addr string // e.g. "127.0.0.1:5514"; use port 0 in tests
	// ReadBuffer, when > 0, sets the socket receive buffer (SO_RCVBUF).
	ReadBuffer int
}

// UDPListener receives one syslog message per datagram.
//
// SECURITY: UDP source attribution is by source address only. UDP source
// addresses are trivially spoofable, so a UDP source is an unauthenticated
// transport: anyone who can route packets to this socket can forge messages
// that are attributed to an allowed source. Use TCP with TLS client
// certificate pins, or HTTP ingest tokens, where authenticity matters.
//
// Datagrams from peers not on any syslog-udp allow-list are counted as
// CountRefused with source "" and dropped without parsing. Datagrams larger
// than MaxFrame are counted as CountOversize for the attributed source.
// Nothing guarantees delivery: the kernel drops datagrams when its buffer is
// full and those losses are not visible here.
type UDPListener struct {
	base
	conn *net.UDPConn
	ran  atomic.Bool
}

// NewUDPListener validates cfg and binds the socket.
func NewUDPListener(cfg UDPConfig) (*UDPListener, error) {
	b, err := newBase(cfg.Common)
	if err != nil {
		return nil, err
	}
	addr, err := net.ResolveUDPAddr("udp", cfg.Addr)
	if err != nil {
		return nil, errConfig
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	if cfg.ReadBuffer > 0 {
		_ = conn.SetReadBuffer(cfg.ReadBuffer)
	}
	return &UDPListener{base: b, conn: conn}, nil
}

// Addr returns the bound local address.
func (l *UDPListener) Addr() net.Addr { return l.conn.LocalAddr() }

// Close releases the socket. Run also closes it when it returns.
func (l *UDPListener) Close() error { return l.conn.Close() }

// Run reads datagrams until ctx is cancelled, then closes the socket and
// returns nil. It returns an error if the socket fails permanently.
func (l *UDPListener) Run(ctx context.Context) error {
	if !l.ran.CompareAndSwap(false, true) {
		return errRunTwice
	}
	stop := context.AfterFunc(ctx, func() { l.conn.Close() })
	defer stop()
	defer l.conn.Close()

	buf := make([]byte, MaxFrame+1)
	backoff := time.Duration(0)
	for {
		n, peer, err := l.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Transient read error: back off so a broken socket cannot spin.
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
		src, ok := l.routes.Load().ByPeer(store.SourceSyslogUDP, peer.Addr(), nil)
		if !ok {
			l.counter.Count("", CountRefused)
			continue
		}
		if n > MaxFrame {
			l.counter.Count(src, CountOversize)
			continue
		}
		l.emit(src, buf[:n])
	}
}
