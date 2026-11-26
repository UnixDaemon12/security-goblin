package intake

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/parse"
	"github.com/UnixDaemon12/security-goblin/internal/store"
	"github.com/UnixDaemon12/security-goblin/internal/syslog"
)

// MaxFrame is the largest transport frame (whole syslog line) intake accepts.
// Larger frames are counted as CountOversize and dropped. After header
// parsing the body must also fit parse.MaxBody, otherwise the frame is
// counted as oversize too.
const MaxFrame = parse.MaxBody + 512

// Common is the configuration shared by every listener.
type Common struct {
	Routes  *Routes          // required; attribution table
	Sink    Sink             // required
	Counter Counter          // optional; nil discards counts
	Clock   func() time.Time // optional; time.Now when nil. Sets Record.Received
	Epoch   uint32           // process boot epoch from the store
	// Seq assigns per-source receipt sequence numbers. Share one Sequencer
	// between all listeners of a process so a source's sequence is monotonic
	// whichever listener received the frame. nil gives the listener its own.
	Seq *Sequencer
}

// Sequencer hands out per-source sequence numbers starting at 1. It is safe
// for concurrent use. Memory grows with the number of distinct attributed
// source ids, which come from configuration only.
type Sequencer struct{ m sync.Map } // string -> *atomic.Uint64

// Next returns the next sequence number for source.
func (s *Sequencer) Next(source string) uint64 {
	if v, ok := s.m.Load(source); ok {
		return v.(*atomic.Uint64).Add(1)
	}
	v, _ := s.m.LoadOrStore(source, new(atomic.Uint64))
	return v.(*atomic.Uint64).Add(1)
}

type nopCounter struct{}

func (nopCounter) Count(string, CountKind) {}

// base holds the validated common configuration of a listener.
type base struct {
	routes  *Routes
	sink    Sink
	counter Counter
	clock   func() time.Time
	epoch   uint32
	seq     *Sequencer
}

func newBase(c Common) (base, error) {
	if c.Routes == nil || c.Sink == nil {
		return base{}, errConfig
	}
	b := base{routes: c.Routes, sink: c.Sink, counter: c.Counter, clock: c.Clock, epoch: c.Epoch, seq: c.Seq}
	if b.counter == nil {
		b.counter = nopCounter{}
	}
	if b.clock == nil {
		b.clock = time.Now
	}
	if b.seq == nil {
		b.seq = new(Sequencer)
	}
	return b, nil
}

// emitResult tells the caller what happened to a frame.
type emitResult uint8

const (
	emitOffered emitResult = iota
	emitEmpty
	emitOversize
	emitDropped
	emitDeferred // refused; the caller keeps the frame and offers it again later
)

// emit trims a trailing CR/LF/NUL, bounds, copies and parses one frame, then
// offers it to the sink. The frame memory may be reused by the caller once
// emit returns. Blank frames are skipped without counting.
func (b *base) emit(source string, frame []byte) emitResult { return b.emitFrame(source, frame, false) }

// emitFrame is emit; with keep, a frame the sink refuses is not counted as
// a drop but as CountDeferred, and emitDeferred tells the caller to keep it
// and offer it again later (the file tailer: the line is still on disk).
func (b *base) emitFrame(source string, frame []byte, keep bool) emitResult {
	for len(frame) > 0 {
		c := frame[len(frame)-1]
		if c != '\n' && c != '\r' && c != 0 {
			break
		}
		frame = frame[:len(frame)-1]
	}
	if len(frame) == 0 {
		return emitEmpty
	}
	if len(frame) > MaxFrame {
		b.counter.Count(source, CountOversize)
		return emitOversize
	}
	line := make([]byte, len(frame))
	copy(line, frame)
	rec := parse.Record{Source: source, Received: b.clock(), Epoch: b.epoch, Line: line}
	syslog.ParseHeader(line, &rec)
	if len(rec.Body) > parse.MaxBody {
		b.counter.Count(source, CountOversize)
		return emitOversize
	}
	rec.Seq = b.seq.Next(source)
	if !b.sink.Offer(rec) {
		if keep {
			b.counter.Count(source, CountDeferred)
			return emitDeferred
		}
		b.counter.Count(source, CountDropped)
		return emitDropped
	}
	return emitOffered
}

// anyPeerAllowed reports whether some enabled source of type typ lists peer in
// its allow-list, ignoring certificate pins. It lets TLS listeners refuse a
// peer before spending a handshake on it.
func (t *Table) anyPeerAllowed(typ store.SourceType, peer netip.Addr) bool {
	peer = peer.Unmap()
	for _, r := range t.sources {
		if r.typ != typ {
			continue
		}
		for _, p := range r.prefixes {
			if p.Contains(peer) {
				return true
			}
		}
	}
	return false
}

// hasSource reports whether an enabled source with this id and type exists.
func (t *Table) hasSource(typ store.SourceType, id string) bool {
	for _, r := range t.sources {
		if r.typ == typ && r.id == id {
			return true
		}
	}
	return false
}

type constErr string

func (e constErr) Error() string { return string(e) }

const (
	errConfig     = constErr("intake: invalid listener configuration")
	errRunTwice   = constErr("intake: Run called more than once")
	errPlatform   = constErr("intake: file tailing is not supported on this platform")
	errFileUnsafe = constErr("intake: tailed path is not a regular, non-world-writable, non-symlink file")
)
