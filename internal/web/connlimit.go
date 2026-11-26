package web

import (
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
)

// EnvMaxConns is AEGIS_MAX_CONNS: the most connections the web listener
// holds open at once (HTTP and TLS alike, suite paths included).
const EnvMaxConns = "AEGIS_MAX_CONNS"

// Connection limit bounds. The default is a documented policy value an
// admin can change within the bounds; that a limit exists is not
// configurable.
const (
	DefaultMaxConns = 512
	MinMaxConns     = 16
	MaxMaxConns     = 65536
)

// parseMaxConns reads AEGIS_MAX_CONNS: unset is DefaultMaxConns, otherwise
// a whole number from MinMaxConns to MaxMaxConns.
func parseMaxConns(v string) (int, error) {
	if v == "" {
		return DefaultMaxConns, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < MinMaxConns || n > MaxMaxConns || strconv.Itoa(n) != v {
		return 0, errors.New(EnvMaxConns + " must be a whole number from " + strconv.Itoa(MinMaxConns) + " to " + strconv.Itoa(MaxMaxConns))
	}
	return n, nil
}

// connLimit counts the web listener's open connections and the ones it
// refused at the cap. One per Server; every listener the server's handler
// is served on goes through LimitListener, so they share the cap.
type connLimit struct {
	max     int64
	open    atomic.Int64
	refused atomic.Uint64
}

// ConnStats is the connection limit's state for status pages.
type ConnStats struct {
	Open    int64
	Max     int64
	Refused uint64 // connections closed on accept because Max were open
}

// ConnStats reports the web listener's connection count, cap and refusals.
func (s *Server) ConnStats() ConnStats {
	return ConnStats{Open: max(s.conns.open.Load(), 0), Max: s.conns.max, Refused: s.conns.refused.Load()}
}

// LimitListener wraps a web listener (plain TCP, before any TLS layer) so
// that at most Config.MaxConns accepted connections are open at once. A
// connection beyond the cap is closed at once, before any byte is read
// (and before a TLS handshake), and counted as refused; Accept then waits
// for the next connection. The accept loop never waits for a slot, so a
// flood of connections cannot stall it, and refusing costs one accept and
// one close. Every listener serving this server's handler must be wrapped.
func (s *Server) LimitListener(ln net.Listener) net.Listener {
	return &limitListener{Listener: ln, lim: &s.conns}
}

type limitListener struct {
	net.Listener
	lim *connLimit
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.lim.open.Add(1) > l.lim.max {
			l.lim.open.Add(-1)
			l.lim.refused.Add(1)
			if tc, ok := c.(*net.TCPConn); ok {
				// Reset rather than linger: the refused client learns at
				// once and no socket waits in TIME_WAIT on our side.
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
			continue
		}
		return &limitConn{Conn: c, lim: l.lim}, nil
	}
}

// limitConn releases its slot exactly once, on the first Close.
type limitConn struct {
	net.Conn
	lim  *connLimit
	once sync.Once
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.lim.open.Add(-1) })
	return err
}
