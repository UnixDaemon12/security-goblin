package intake

import (
	"bufio"
	"errors"
	"io"
)

// FrameStatus says whether Framer.Next returned a usable frame.
type FrameStatus uint8

const (
	FrameOK       FrameStatus = iota // frame returned (may be empty: blank line)
	FrameOversize                    // an LF-delimited frame exceeded the limit and was discarded
)

var (
	// ErrFrameTooLarge: an octet-counted frame declared a length over the
	// limit. The stream cannot be resynchronised; close the connection.
	ErrFrameTooLarge = errors.New("intake: octet-counted frame over limit")
)

// Framer splits a syslog TCP stream (RFC 6587) into frames, auto-detecting per
// message between octet counting ("LEN SP <PRI>...") and LF-delimited
// (non-transparent) framing.
//
// A message is treated as octet-counted only when it starts with 1..10 digits
// (no leading zero), one SP and then '<'. Anything else is read up to the next
// LF. The reader never grows past max plus a small constant: an LF frame
// longer than max is reported as FrameOversize and skipped up to the next LF;
// an octet-counted frame over max returns ErrFrameTooLarge.
//
// What is NOT guaranteed: RFC 6587 framing is ambiguous. An LF-delimited line
// that happens to start with "digits SP <" is read as octet-counted. Framing
// says nothing about the sender's identity or the content's validity.
type Framer struct {
	r       *bufio.Reader
	max     int
	pending int // bytes of the last octet frame still to discard
}

// NewFramer returns a Framer reading from r with a frame limit of max bytes
// (excluding a trailing CR LF on LF frames). max must be >= 1.
func NewFramer(r io.Reader, max int) *Framer {
	if max < 1 {
		max = 1
	}
	return &Framer{r: bufio.NewReaderSize(r, max+16), max: max}
}

// Next returns the next frame. The returned slice is only valid until the
// next call. A final LF-less frame at EOF is returned with a nil error; the
// following call returns io.EOF. A partial octet-counted frame at EOF returns
// io.ErrUnexpectedEOF. Read errors (including deadlines) are returned as is.
func (f *Framer) Next() ([]byte, FrameStatus, error) {
	if f.pending > 0 {
		_, _ = f.r.Discard(f.pending) // already buffered by Peek
		f.pending = 0
	}
	first, err := f.r.Peek(1)
	if len(first) == 0 {
		return nil, FrameOK, err
	}
	if first[0] >= '1' && first[0] <= '9' {
		if frame, ok, err := f.octet(); ok || err != nil {
			return frame, FrameOK, err
		}
	}
	return f.lf()
}

// octet tries octet-counted framing. ok=false means "not octet framing, fall
// back to LF" and nothing was consumed.
func (f *Framer) octet() ([]byte, bool, error) {
	i := 1
	for {
		pk, err := f.r.Peek(i + 1)
		if len(pk) < i+1 {
			if errors.Is(err, io.EOF) {
				return nil, false, nil
			}
			return nil, false, err
		}
		c := pk[i]
		if c >= '0' && c <= '9' && i < 10 {
			i++
			continue
		}
		if c != ' ' {
			return nil, false, nil
		}
		pk, err = f.r.Peek(i + 2)
		if len(pk) < i+2 {
			if errors.Is(err, io.EOF) {
				return nil, false, nil
			}
			return nil, false, err
		}
		if pk[i+1] != '<' {
			return nil, false, nil
		}
		n := 0
		for _, d := range pk[:i] {
			n = n*10 + int(d-'0')
			if n > f.max {
				return nil, true, ErrFrameTooLarge
			}
		}
		_, _ = f.r.Discard(i + 1)
		frame, err := f.r.Peek(n)
		if len(frame) < n {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, true, err
		}
		f.pending = n
		return frame, true, nil
	}
}

func (f *Framer) lf() ([]byte, FrameStatus, error) {
	line, err := f.r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = f.r.ReadSlice('\n')
		}
		if errors.Is(err, io.EOF) {
			err = nil // the next call reports EOF
		}
		return nil, FrameOversize, err
	}
	if err != nil {
		if errors.Is(err, io.EOF) && len(line) > 0 {
			if len(line) > f.max {
				return nil, FrameOversize, nil
			}
			return line, FrameOK, nil // final frame without LF
		}
		return nil, FrameOK, err // a partial frame is lost on a read error
	}
	trimmed := line[:len(line)-1]
	if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) > f.max {
		return nil, FrameOversize, nil
	}
	return trimmed, FrameOK, nil
}
