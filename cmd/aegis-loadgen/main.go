// Command aegis-loadgen is a development-only synthetic load generator for
// Security Goblin performance runs. It sends a mix of sshd and pfSense
// filterlog syslog lines at a fixed rate over UDP and/or TCP to a server on
// the same machine.
//
// Safety: targets must be loopback IP addresses (127.0.0.0/8 or ::1); any
// other address is refused, so the tool cannot be pointed at another host.
// Every address in the generated lines is from the documentation ranges
// (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and every host name ends
// in example.com. The lines carry no secrets.
//
// Example (server with AEGIS_SYSLOG_UDP=127.0.0.1:5514 and a syslog-udp
// source allowing 127.0.0.1):
//
//	aegis-loadgen -udp 127.0.0.1:5514 -rate 5000 -duration 60s
//
// It prints one summary line: lines sent per transport, send errors, and
// the achieved rate. Lines the server drops are visible in its source
// counters (dropped), not here.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

const (
	maxRate     = 1_000_000
	maxDuration = 24 * time.Hour
	tickEvery   = 10 * time.Millisecond
)

type options struct {
	udp, tcp string
	rate     int
	duration time.Duration
	sshShare float64 // fraction of sshd lines; the rest are filterlog
	octet    bool    // TCP framing: RFC 6587 octet counting instead of LF
}

type result struct {
	udpSent, tcpSent uint64
	errors           uint64
	elapsed          time.Duration
}

func (r result) String() string {
	total := r.udpSent + r.tcpSent
	rate := 0.0
	if r.elapsed > 0 {
		rate = float64(total) / r.elapsed.Seconds()
	}
	return fmt.Sprintf("sent udp=%d tcp=%d errors=%d elapsed=%s rate=%.0f/s", r.udpSent, r.tcpSent, r.errors, r.elapsed.Round(time.Millisecond), rate)
}

func main() {
	var o options
	fs := flag.NewFlagSet("aegis-loadgen", flag.ContinueOnError)
	fs.StringVar(&o.udp, "udp", "", "UDP syslog target (loopback host:port)")
	fs.StringVar(&o.tcp, "tcp", "", "TCP syslog target (loopback host:port)")
	fs.IntVar(&o.rate, "rate", 1000, "lines per second in total")
	fs.DurationVar(&o.duration, "duration", 10*time.Second, "how long to send")
	fs.Float64Var(&o.sshShare, "ssh-share", 0.5, "fraction of sshd lines (0..1); the rest are filterlog")
	fs.BoolVar(&o.octet, "octet", false, "use RFC 6587 octet counting on TCP instead of LF framing")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if err := validate(&o); err != nil {
		fmt.Fprintln(os.Stderr, "aegis-loadgen:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := run(ctx, o)
	fmt.Println(res)
	if err != nil {
		fmt.Fprintln(os.Stderr, "aegis-loadgen:", err)
		os.Exit(1)
	}
}

func validate(o *options) error {
	if o.udp == "" && o.tcp == "" {
		return errors.New("set -udp and/or -tcp")
	}
	for _, a := range []string{o.udp, o.tcp} {
		if a != "" && !loopbackTarget(a) {
			return fmt.Errorf("target %q is not a loopback IP address and port; this tool only sends to this machine", a)
		}
	}
	if o.rate < 1 || o.rate > maxRate {
		return fmt.Errorf("-rate must be 1..%d", maxRate)
	}
	if o.duration <= 0 || o.duration > maxDuration {
		return fmt.Errorf("-duration must be more than 0 and at most %s", maxDuration)
	}
	if !(o.sshShare >= 0 && o.sshShare <= 1) {
		return errors.New("-ssh-share must be between 0 and 1")
	}
	return nil
}

func loopbackTarget(a string) bool {
	ap, err := netip.ParseAddrPort(a)
	return err == nil && ap.Port() != 0 && ap.Addr().Unmap().IsLoopback()
}

// line returns the i-th synthetic syslog line. Every share-th line is
// sshd by a deterministic pattern (no randomness, so runs repeat).
func line(i uint64, sshShare float64) []byte {
	ts := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC).Add(time.Duration(i%86400) * time.Second).Format(time.Stamp)
	// Spread over the three documentation /24s and 250 hosts each.
	ranges := [3]string{"192.0.2.", "198.51.100.", "203.0.113."}
	src := ranges[i%3] + strconv.FormatUint(i%250+1, 10)
	if float64(i%1000) < sshShare*1000 {
		users := [4]string{"svc-backup", "deploy", "operator", "root"} // role-style accounts, never personal names
		u := users[i%4]
		if i%7 == 0 {
			return fmt.Appendf(nil, "<38>%s host%d.example.com sshd[%d]: Accepted publickey for %s from %s port %d ssh2", ts, i%5, 1000+i%30000, u, src, 40000+i%20000)
		}
		return fmt.Appendf(nil, "<38>%s host%d.example.com sshd[%d]: Failed password for %s from %s port %d ssh2", ts, i%5, 1000+i%30000, u, src, 40000+i%20000)
	}
	action := "block"
	if i%3 == 0 {
		action = "pass"
	}
	return fmt.Appendf(nil, "<134>%s fw1.example.com filterlog[%d]: 5,,,1000000103,igb0,match,%s,in,4,0x0,,64,%d,0,none,6,tcp,60,%s,192.0.2.10,%d,%d,0,S,%d,,64240,,mss",
		ts, 2000+i%1000, action, 10000+i%50000, src, 40000+i%20000, []int{22, 443, 3389, 8080}[i%4], 1000+i)
}

type sender struct {
	udp   net.Conn
	tcp   net.Conn
	octet bool
}

func dial(o options) (*sender, error) {
	s := &sender{octet: o.octet}
	var err error
	if o.udp != "" {
		if s.udp, err = net.Dial("udp", o.udp); err != nil {
			return nil, err
		}
	}
	if o.tcp != "" {
		if s.tcp, err = net.DialTimeout("tcp", o.tcp, 5*time.Second); err != nil {
			s.close()
			return nil, err
		}
	}
	return s, nil
}

func (s *sender) close() {
	if s.udp != nil {
		s.udp.Close()
	}
	if s.tcp != nil {
		s.tcp.Close()
	}
}

func writeTCP(w io.Writer, b []byte, octet bool) error {
	var err error
	if octet {
		_, err = fmt.Fprintf(w, "%d %s", len(b), b)
	} else {
		_, err = w.Write(append(b, '\n'))
	}
	return err
}

// run sends lines until the duration passes or ctx ends. Lines alternate
// between the configured transports. A TCP write error closes the TCP
// side for the rest of the run (counted); UDP errors are counted per line.
func run(ctx context.Context, o options) (result, error) {
	var r result
	s, err := dial(o)
	if err != nil {
		return r, err
	}
	defer s.close()
	start := time.Now()
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	deadline := start.Add(o.duration)
	var i uint64
	for {
		now := time.Now()
		if !now.Before(deadline) {
			break
		}
		// Lines due by now at the configured rate.
		due := uint64(float64(o.rate) * now.Sub(start).Seconds())
		for ; i < due; i++ {
			b := line(i, o.sshShare)
			useTCP := s.tcp != nil && (s.udp == nil || i%2 == 1)
			switch {
			case useTCP:
				if err := writeTCP(s.tcp, b, s.octet); err != nil {
					r.errors++
					s.tcp.Close()
					s.tcp = nil
					continue
				}
				r.tcpSent++
			case s.udp != nil:
				if _, err := s.udp.Write(b); err != nil {
					r.errors++
					continue
				}
				r.udpSent++
			default:
				r.elapsed = time.Since(start)
				return r, errors.New("every transport failed")
			}
		}
		select {
		case <-ctx.Done():
			r.elapsed = time.Since(start)
			return r, nil
		case <-t.C:
		}
	}
	r.elapsed = time.Since(start)
	return r, nil
}
