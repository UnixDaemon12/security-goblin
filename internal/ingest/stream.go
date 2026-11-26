package ingest

import (
	"bufio"
	"encoding/json"
	"errors"
	"github.com/UnixDaemon12/security-goblin/internal/health"
	"github.com/UnixDaemon12/security-goblin/internal/pipeline"
	"io"
	"time"
)

const MaxStreamRecords = 4096

var ErrStreamConfig = errors.New("invalid offline stream configuration")
var ErrStreamInput = errors.New("offline stream input incomplete")
var ErrStreamLimit = errors.New("offline stream record limit reached")
var ErrStreamOutput = errors.New("offline stream output incomplete")

type Summary struct {
	Complete        bool          `json:"complete"`
	Code            string        `json:"code"`
	Attempted       int           `json:"attempted"`
	FindingsWritten int           `json:"findings_written"`
	Visibility      []health.View `json:"visibility"`
}
type checkedWriter struct{ out io.Writer }

func (w checkedWriter) Write(b []byte) (int, error) {
	n, err := w.out.Write(b)
	if err == nil && n != len(b) {
		return n, io.ErrShortWrite
	}
	return n, err
}

// RunOffline consumes bounded normalized NDJSON with a single trusted fixture
// receipt time. This is NOT a live stream API: caller must supply local bounded
// readers/writers; generic blocked I/O cannot be cancelled by this function.
// Findings may precede a failure. Consumers MUST inspect Complete and error;
// successful Write is not durable delivery. No heartbeat/coverage is inferred.
// At most limit+1 bounded frames are inspected, with at most limit processed.
// Scanner may prefetch additional bytes within its fixed-size input buffer.
// LF and CRLF delimiters are supported; the final newline is optional.
// Delimiter bytes do not count toward the 4096-byte normalized JSON limit.
func RunOffline(in io.Reader, out io.Writer, source string, now time.Time, limit int) (Summary, error) {
	s, _, err := runOffline(in, out, source, now, limit, false)
	return s, err
}

// SummarizeOffline applies the same stream bounds and detector but does not
// serialize any finding. The separate count is in-memory, not durable delivery.
func SummarizeOffline(in io.Reader, source string, now time.Time, limit int) (Summary, int, error) {
	return runOffline(in, nil, source, now, limit, true)
}

func runOffline(in io.Reader, out io.Writer, source string, now time.Time, limit int, summaryOnly bool) (Summary, int, error) {
	s := Summary{Code: "config"}
	if in == nil || (!summaryOnly && out == nil) || now.IsZero() || limit < 1 || limit > MaxStreamRecords {
		return s, 0, ErrStreamConfig
	}
	c := New()
	if err := c.Register(source); err != nil {
		return s, 0, ErrStreamConfig
	}
	found := 0
	finish := func(code string, err error) (Summary, int, error) {
		s.Code = code
		s.Complete = err == nil
		s.Visibility, _ = c.Snapshot(now)
		return s, found, err
	}
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, pipeline.MaxEventBytes+2), pipeline.MaxEventBytes+2)
	enc := json.NewEncoder(checkedWriter{out})
	for scan.Scan() {
		if s.Attempted == limit {
			return finish("record_limit", ErrStreamLimit)
		}
		s.Attempted++
		r, err := c.Process(source, scan.Bytes(), now)
		if err != nil {
			return finish("processing", err)
		}
		if r.Finding != nil {
			found++
			if summaryOnly {
				continue
			}
			if err := enc.Encode(r.Finding); err != nil {
				return finish("output", ErrStreamOutput)
			}
			s.FindingsWritten++
		}
	}
	if scan.Err() != nil {
		return finish("input", ErrStreamInput)
	}
	return finish("eof", nil)
}
