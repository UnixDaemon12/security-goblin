package intake

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// DefaultPoll is the file tailer's default poll interval.
const DefaultPoll = time.Second

// fileChunk is the tailer's read buffer size; it must exceed MaxFrame+2.
const fileChunk = 64 << 10

// OffsetStore persists the tailer's position so a restart resumes where it
// stopped. Implementations must be safe for use from the tailer goroutine.
// Save is called after each poll that consumed data and on shutdown.
type OffsetStore interface {
	Load(source string) (inode uint64, offset int64, ok bool)
	Save(source string, inode uint64, offset int64)
}

// FileConfig configures a FileTailer.
type FileConfig struct {
	Common
	Source  string      // id of an enabled source of type "file"; event.ValidID
	Path    string      // absolute path, fixed in config
	Offsets OffsetStore // optional; nil = no resume (start per StartAtEnd)
	// Queue, optional, persists the rotated-away file and the queued files
	// kept while a line is held, so a stop (shutdown, restart, source
	// disabled or path changed) resumes them. nil = whatever cannot be
	// resumed is counted CountDropped when the tailer stops.
	Queue QueueStore
	// OnLost, optional, is told why each file was counted CountDropped
	// because it could not be read or resumed (one call per count). It is
	// called from the tailer goroutine and must not block.
	OnLost func(source, reason string)
	Poll   time.Duration // default 1s
	// StartAtEnd, when there is no usable saved offset for the current file,
	// starts at its end instead of its beginning (skipping history).
	StartAtEnd bool
}

// FileTailer follows one local log file by polling (no inotify).
//
// Safety: the path must be a regular file, not a symlink (checked with Lstat
// and opened with O_NOFOLLOW|O_NONBLOCK, then the open descriptor is checked
// to be the same file), and not world-writable. A refused or missing file is
// retried each poll; a refusal is counted once (CountRefused) per change of
// state. Lines are read with a bounded buffer: a line longer than MaxFrame is
// counted CountOversize and skipped up to the next LF. Each line goes
// through syslog.ParseHeader (BSD lines without PRI are common in files).
//
// Backpressure: when the sink refuses a line, the tailer stops at that line
// and keeps it (and every line after it) on disk: the saved offset stays
// before it and the next poll offers it again. It is counted CountDeferred
// (a delay, not a drop), at most once per poll, so a sink that keeps
// refusing costs one Offer per poll interval, never a busy loop. While a
// line is held, a rotated-away file stays open until it has been read to
// its end.
//
// Rotation: when the path's inode changes, the old file is read to its end
// (a final line without LF is emitted), closed, and the new file is read
// from offset 0. Truncation (size below the read position) restarts at 0;
// held lines that were already read are then counted CountDropped (the
// file no longer has them).
// The source must be present and enabled in the routes table; otherwise the
// file is closed and nothing is read.
//
// Rotation while a line is held: the path is still checked every poll. A
// new file that appears there is opened (with the same safety checks) and
// queued, so rotations during backpressure lose nothing; the queued files
// are read in order, each from offset 0, once the held line is accepted. At
// most maxPendingFiles files are queued; a file that could not be queued
// and then leaves the path unread is counted CountDropped once (its line
// count is unknown), so the gap stays visible.
//
// Stop while files are queued: when the tailer stops (shutdown, restart,
// the source disabled or its path changed) while it still has a
// rotated-away file or queued files, it saves the chain (inode and offset
// of each, plus a hash of the path) in Queue. The next start on the same
// path finds each file again, at the path or under another name in the
// same directory that starts with the path's base name (logrotate's .1 or
// -date names), checked like any opened file and matched by inode, and
// reads them in order from their saved offsets. A file that cannot be
// found, is shorter than its saved offset, or belongs to a different path
// is counted CountDropped once with a reason (OnLost). Without a Queue,
// the files are counted CountDropped at stop (the file still at the path
// is not: the next start reads it). A source that is never started again
// is never counted.
//
// What is NOT guaranteed: polling can miss a file that is rotated more than
// once within one interval (the middle file is never read). The offset is
// saved after each poll, so a crash can re-read up to one poll's lines
// (duplicates with new sequence numbers), and a rotation while stopped skips
// whatever was appended to the old file after the saved offset. Inode reuse
// after rotation is only detected through truncation. The parent directory's
// permissions are not checked.
type FileTailer struct {
	base
	src        string
	path       string
	offsets    OffsetStore
	poll       time.Duration
	startAtEnd bool
	ran        atomic.Bool

	f          *os.File
	ino        uint64
	readPos    int64 // file offset after the last read
	buf        []byte
	n          int  // bytes pending in buf (partial line)
	discarding bool // skipping the rest of an oversize line
	held       bool // the sink refused the line at buf[0]; offer it again next poll
	refused    bool // last open attempt was refused (counted once)
	first      bool // next open is the first since Run started (use saved offset)

	pending []pendingFile // files that replaced f at the path while a line was held, oldest first
	unseen  uint64        // inode at the path that could not be queued (0 = none)

	queue       QueueStore
	onLost      func(source, reason string)
	queueStored bool         // Queue may hold a non-empty chain for this source
	resumeDone  bool         // the saved chain was looked at since the last start or closeAll
	queueSynced bool         // lastQueue is what Queue holds
	lastQueue   []QueuedFile // the chain last saved (nil = cleared)
}

// maxPendingFiles bounds the rotated-in files kept open while a line is held.
const maxPendingFiles = 4

// pendingFile is a file opened (safely) at the path after f was rotated away.
type pendingFile struct {
	f   *os.File
	ino uint64
	off int64 // where to start reading (0 unless resumed after a restart)
}

// NewFileTailer validates cfg.
func NewFileTailer(cfg FileConfig) (*FileTailer, error) {
	b, err := newBase(cfg.Common)
	if err != nil {
		return nil, err
	}
	if !event.ValidID(cfg.Source) || !filepath.IsAbs(cfg.Path) || filepath.Clean(cfg.Path) != cfg.Path {
		return nil, errConfig
	}
	t := &FileTailer{base: b, src: cfg.Source, path: cfg.Path, offsets: cfg.Offsets, poll: cfg.Poll,
		startAtEnd: cfg.StartAtEnd, first: true, queue: cfg.Queue, onLost: cfg.OnLost}
	if t.poll <= 0 {
		t.poll = DefaultPoll
	}
	return t, nil
}

// Run polls until ctx is cancelled, then saves the offset, closes the file
// and returns nil.
func (t *FileTailer) Run(ctx context.Context) error {
	if !t.ran.CompareAndSwap(false, true) {
		return errRunTwice
	}
	if !tailSupported {
		return errPlatform
	}
	t.buf = make([]byte, fileChunk)
	defer t.closeAll()
	tick := time.NewTicker(t.poll)
	defer tick.Stop()
	for {
		t.pollOnce(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

func (t *FileTailer) committed() int64 { return t.readPos - int64(t.n) }

func (t *FileTailer) save() {
	if t.offsets != nil && t.f != nil {
		t.offsets.Save(t.src, t.ino, t.committed())
	}
}

func (t *FileTailer) closeFile() {
	if t.f == nil {
		return
	}
	t.save()
	_ = t.f.Close()
	t.f, t.ino, t.readPos, t.n, t.discarding, t.held = nil, 0, 0, 0, false, false
}

// closeAll closes the current file and every queued file. Files that are
// no longer at the path are saved in the queue store so the next start
// resumes them; without one, those with unread data are counted dropped.
func (t *FileTailer) closeAll() {
	if t.f == nil && len(t.pending) == 0 {
		t.unseen = 0
		return
	}
	if t.queue == nil || !t.saveQueue() {
		t.countUnresumable() // nothing will resume them
	}
	t.closeFile()
	for _, p := range t.pending {
		_ = p.f.Close()
	}
	t.pending, t.unseen = nil, 0
	t.resumeDone = false
	if t.offsets != nil {
		// A later open (the source routed again) resumes from what was
		// just saved instead of re-reading the file from 0.
		t.first = true
	}
}

// lose counts one file (or its unread rest) as dropped and reports why.
func (t *FileTailer) lose(reason string) {
	t.counter.Count(t.src, CountDropped)
	if t.onLost != nil {
		t.onLost(t.src, reason)
	}
}

// pathIno is the inode at the path (ok false when missing or unusable).
func (t *FileTailer) pathIno() (uint64, bool) {
	lfi, err := os.Lstat(t.path)
	if err != nil || !safeMode(lfi) {
		return 0, false
	}
	return fileIno(lfi)
}

// countUnresumable counts, at stop without a queue store, each file that
// is no longer at the path and still has unread data.
func (t *FileTailer) countUnresumable() {
	at, atOK := t.pathIno()
	if t.f != nil && !(atOK && at == t.ino) && (t.held || t.n > 0 || unreadAfter(t.f, t.readPos)) {
		t.lose(LostNotPersisted)
	}
	for _, p := range t.pending {
		if atOK && p.ino == at {
			continue // the next start reads it at the path
		}
		if unreadAfter(p.f, p.off) {
			t.lose(LostNotPersisted)
		}
	}
}

// unreadAfter reports whether f is longer than off (or cannot be checked).
func unreadAfter(f *os.File, off int64) bool {
	fi, err := f.Stat()
	return err != nil || fi.Size() > off
}

// chain is the resume chain: the current file and every queued file, when
// the current file is no longer at the path or files are queued; nil
// otherwise (the plain saved offset covers it).
func (t *FileTailer) chain() []QueuedFile {
	if t.f == nil {
		return nil
	}
	if len(t.pending) == 0 {
		if at, ok := t.pathIno(); ok && at == t.ino {
			return nil
		}
	}
	q := make([]QueuedFile, 0, 1+len(t.pending))
	q = append(q, QueuedFile{Inode: t.ino, Offset: t.committed()})
	for _, p := range t.pending {
		q = append(q, QueuedFile{Inode: p.ino, Offset: p.off})
	}
	return q
}

// saveQueue stores the chain when it changed since the last save. It
// reports whether the queue store now holds the current chain.
func (t *FileTailer) saveQueue() bool {
	if t.queue == nil {
		return false
	}
	q := t.chain()
	if len(q) == 0 && !t.queueStored {
		return true
	}
	if t.queueSynced && equalChain(q, t.lastQueue) {
		return true
	}
	if !t.queue.SaveQueue(t.src, ResumeQueue{PathHash: PathHash(t.path), Files: q}) {
		return false
	}
	t.lastQueue = q
	t.queueStored = len(q) > 0
	t.queueSynced = true
	return true
}

func equalChain(a, b []QueuedFile) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// resume reopens a saved chain at the first start. It reports whether a
// current file was set.
func (t *FileTailer) resume() bool {
	q, found := t.queue.LoadQueue(t.src)
	if !found {
		return false
	}
	t.queueStored = true // cleared by the next save once consumed
	t.queueSynced = false
	if len(q.Files) == 0 {
		_ = t.saveQueue()
		return false
	}
	if q.PathHash != PathHash(t.path) {
		for range q.Files {
			t.lose(LostPathChanged)
		}
		_ = t.saveQueue()
		return false
	}
	seen := map[uint64]bool{}
	for _, qf := range q.Files {
		if seen[qf.Inode] {
			continue
		}
		seen[qf.Inode] = true
		f, size, ok := findByInode(t.path, qf.Inode)
		if !ok {
			t.lose(LostRotatedGone)
			continue
		}
		off := qf.Offset
		if off < 0 || off > size {
			t.lose(LostTruncated)
			off = 0
		}
		if t.f == nil {
			if off > 0 {
				if _, err := f.Seek(off, io.SeekStart); err != nil {
					_ = f.Close()
					t.lose(LostRotatedGone)
					continue
				}
			}
			t.f, t.ino, t.readPos, t.n, t.discarding, t.held = f, qf.Inode, off, 0, false, false
			continue
		}
		if len(t.pending) >= maxPendingFiles {
			_ = f.Close()
			t.lose(LostQueueFull)
			continue
		}
		t.pending = append(t.pending, pendingFile{f: f, ino: qf.Inode, off: off})
	}
	if t.f == nil {
		_ = t.saveQueue()
	}
	return t.f != nil
}

// maxResumeScan bounds the directory entries looked at to find a
// rotated-away file again.
const maxResumeScan = 4096

// findByInode opens the file with inode ino: the path itself, or a name in
// the path's directory that starts with the path's base name. Each
// candidate is checked like any tailed file (regular, not a symlink, not
// world-writable, the opened descriptor the same file).
func findByInode(path string, ino uint64) (*os.File, int64, bool) {
	try := func(p string) (*os.File, int64, bool) {
		lfi, err := os.Lstat(p)
		if err != nil {
			return nil, 0, false
		}
		if li, ok := fileIno(lfi); !ok || li != ino {
			return nil, 0, false
		}
		f, fino, size, ok := openChecked(p, lfi)
		if !ok {
			return nil, 0, false
		}
		if fino != ino {
			_ = f.Close()
			return nil, 0, false
		}
		return f, size, true
	}
	if f, size, ok := try(path); ok {
		return f, size, true
	}
	dir, base := filepath.Dir(path), filepath.Base(path)
	d, err := os.Open(dir)
	if err != nil {
		return nil, 0, false
	}
	defer d.Close()
	for scanned := 0; scanned < maxResumeScan; {
		names, err := d.Readdirnames(256)
		for _, n := range names {
			scanned++
			if n == base || !strings.HasPrefix(n, base) {
				continue
			}
			if f, size, ok := try(filepath.Join(dir, n)); ok {
				return f, size, true
			}
		}
		if err != nil || len(names) == 0 {
			break
		}
	}
	return nil, 0, false
}

// queued reports whether ino is the current file or a queued one.
func (t *FileTailer) queued(ino uint64) bool {
	if t.f != nil && ino == t.ino {
		return true
	}
	for _, p := range t.pending {
		if p.ino == ino {
			return true
		}
	}
	return false
}

// lost counts the unqueued file at the path as dropped once it is gone.
func (t *FileTailer) lost() {
	if t.unseen != 0 {
		t.unseen = 0
		t.lose(LostUnqueued)
	}
}

// watchRotation runs while a line is held: a new file at the path is opened
// and queued so a further rotation cannot take it away unread.
func (t *FileTailer) watchRotation() {
	lfi, err := os.Lstat(t.path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			t.lost() // renamed away before it could be queued
		}
		return
	}
	ino, ok := fileIno(lfi)
	if !ok {
		return
	}
	if t.unseen != 0 && ino != t.unseen {
		t.lost()
	}
	if t.queued(ino) || !safeMode(lfi) {
		return
	}
	if len(t.pending) >= maxPendingFiles {
		t.unseen = ino
		return
	}
	f, fino, _, ok := openChecked(t.path, lfi)
	if !ok {
		return
	}
	if fino != ino {
		_ = f.Close()
		return
	}
	t.pending = append(t.pending, pendingFile{f: f, ino: fino})
}

// openChecked opens path without following links and checks that the open
// descriptor is the regular, not world-writable file lfi describes.
func openChecked(path string, lfi os.FileInfo) (*os.File, uint64, int64, bool) {
	if !safeMode(lfi) {
		return nil, 0, 0, false
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, 0, 0, false
	}
	ffi, err := f.Stat()
	ino, ok := fileIno(ffi)
	if err != nil || !ok || !safeMode(ffi) || !os.SameFile(lfi, ffi) {
		_ = f.Close()
		return nil, 0, 0, false
	}
	return f, ino, ffi.Size(), true
}

func (t *FileTailer) refuse() {
	if !t.refused {
		t.refused = true
		t.counter.Count(t.src, CountRefused)
	}
}

// open opens the path safely. Missing files return without counting. The
// first open after a start (or after closeAll) resumes a saved chain first.
func (t *FileTailer) open() {
	if t.queue != nil && !t.resumeDone {
		t.resumeDone = true
		if t.resume() {
			t.first = false
			return
		}
	}
	lfi, err := os.Lstat(t.path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			t.refuse()
		}
		return
	}
	f, ino, size, ok := openChecked(t.path, lfi)
	if !ok {
		t.refuse()
		return
	}
	t.refused = false
	if t.unseen != 0 && t.unseen != ino {
		t.lost()
	}
	t.unseen = 0
	start := int64(0)
	if t.first {
		t.first = false
		if t.offsets != nil {
			if sino, off, ok := t.offsets.Load(t.src); ok && sino == ino && off >= 0 && off <= size {
				start = off
			} else if !ok && t.startAtEnd {
				start = size
			}
		} else if t.startAtEnd {
			start = size
		}
	}
	if start > 0 {
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			_ = f.Close()
			return
		}
	}
	t.f, t.ino, t.readPos, t.n, t.discarding, t.held = f, ino, start, 0, false, false
}

func safeMode(fi os.FileInfo) bool {
	m := fi.Mode()
	return m.IsRegular() && m&fs.ModeSymlink == 0 && m.Perm()&0o002 == 0
}

func (t *FileTailer) pollOnce(ctx context.Context) {
	if !t.routes.Load().hasSource(store.SourceFile, t.src) {
		t.closeAll()
		return
	}
	if t.f == nil {
		t.open()
		if t.f == nil {
			return
		}
	}
	// Truncation: the file is shorter than what we have read.
	if fi, err := t.f.Stat(); err == nil && fi.Size() < t.readPos {
		if _, err := t.f.Seek(0, io.SeekStart); err == nil {
			t.dropHeld()
			t.readPos, t.n, t.discarding = 0, 0, false
		}
	}
	t.drain(ctx)
	stuck := t.held
	// Rotation: the path now names a different file (or a file was queued
	// while a line was held). Each step moves to a queued file or opens the
	// path, so the loop is bounded by the queue plus one.
	for step := 0; !stuck && step <= maxPendingFiles+1 && t.rotated(); step++ {
		t.drain(ctx)
		if t.held {
			stuck = true
			break
		}
		if t.n > 0 && !t.discarding {
			if t.emitFrame(t.src, t.buf[:t.n], true) == emitDeferred {
				// Keep the final partial line and the old file.
				stuck = true
				break
			}
		}
		t.n = 0
		t.closeFile()
		if len(t.pending) > 0 {
			p := t.pending[0]
			t.pending[0] = pendingFile{}
			t.pending = t.pending[1:]
			if len(t.pending) == 0 {
				t.pending = nil
			}
			if p.off > 0 {
				if _, err := p.f.Seek(p.off, io.SeekStart); err != nil {
					_ = p.f.Close()
					t.lose(LostRotatedGone)
					break
				}
			}
			t.f, t.ino, t.readPos, t.n, t.discarding, t.held = p.f, p.ino, p.off, 0, false, false
		} else {
			t.open()
			if t.f == nil {
				break
			}
		}
		t.drain(ctx)
		stuck = t.held
	}
	if stuck {
		// The sink refused a line: keep it (and this file) for the next poll,
		// but keep watching the path so further rotations are not lost.
		t.watchRotation()
	}
	t.save()
	t.saveQueue()
}

// rotated reports whether the current file is no longer the one at the
// path: a file is queued behind it, or the path names another file. A
// missing path is not a rotation (the old file is kept until a new one
// appears).
func (t *FileTailer) rotated() bool {
	if len(t.pending) > 0 {
		return true
	}
	lfi, err := os.Lstat(t.path)
	if err != nil {
		return false
	}
	ino, ok := fileIno(lfi)
	return !ok || ino != t.ino || !safeMode(lfi)
}

// dropHeld counts the complete lines still held in the buffer as dropped:
// they are discarded (truncation) and the file no longer has them.
func (t *FileTailer) dropHeld() {
	if !t.held {
		return
	}
	for _, c := range t.buf[:t.n] {
		if c == '\n' {
			t.counter.Count(t.src, CountDropped)
		}
	}
	t.held = false
}

// drain reads to EOF, emitting complete lines. It stops at the first line
// the sink refuses and keeps it at the start of the buffer (held); the
// saved offset (committed) then stays before it.
func (t *FileTailer) drain(ctx context.Context) {
	for ctx.Err() == nil {
		var m int
		var err error
		readable := t.n < len(t.buf) // a buffer full of held lines is emptied first
		if readable {
			m, err = t.f.Read(t.buf[t.n:])
		}
		t.readPos += int64(m)
		t.n += m
		start := 0
		held := false
		for i := 0; i < t.n; i++ {
			if t.buf[i] != '\n' {
				continue
			}
			if t.discarding {
				t.discarding = false
			} else {
				ln := t.buf[start:i]
				if len(ln) > MaxFrame+1 { // +1 for a CR
					t.counter.Count(t.src, CountOversize)
				} else if t.emitFrame(t.src, ln, true) == emitDeferred {
					held = true
					break
				}
			}
			start = i + 1
		}
		copy(t.buf, t.buf[start:t.n])
		t.n -= start
		t.held = held
		if held {
			return
		}
		if t.n > MaxFrame+1 {
			if !t.discarding {
				t.counter.Count(t.src, CountOversize)
				t.discarding = true
			}
			t.n = 0
		} else if t.discarding {
			t.n = 0
		}
		if err != nil || (m == 0 && readable) {
			return
		}
	}
}
