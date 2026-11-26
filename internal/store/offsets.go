package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// FileOffsetPrefix starts the settings key of a file source's saved tail
// position: "file.offset.<source>".
const FileOffsetPrefix = "file.offset."

// fileOffsetHashed starts the key of a source id that is not a valid
// settings key (upper case, ':' or too long). It differs from
// FileOffsetPrefix at its 12th byte, so the two key spaces cannot collide.
const fileOffsetHashed = "file.offset-h."

const offsetTimeout = 5 * time.Second

// FileOffsetKey is the settings key holding source's tail position:
// FileOffsetPrefix + source when that is a valid settings key, otherwise a
// key derived from the SHA-256 of the source id. "" for an invalid id.
func FileOffsetKey(source string) string {
	if !event.ValidID(source) {
		return ""
	}
	if k := FileOffsetPrefix + source; validAction(k) {
		return k
	}
	sum := sha256.Sum256([]byte(source))
	return fileOffsetHashed + hex.EncodeToString(sum[:16])
}

type fileOffset struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

// FileOffsets keeps file tailer positions in store settings. It implements
// intake.FileTailer's OffsetStore (Load/Save) and is safe for concurrent
// use.
//
// Values are JSON {"inode":N,"offset":N}. Load treats anything else (bad
// JSON, a missing or unknown field, a negative offset, a read error) as "no saved
// position", so the tailer falls back to its configured start; it never
// guesses. Save skips a write when the position is unchanged since the
// last successful save or load.
//
// Not guaranteed: Save has no error path (the tailer cannot act on one), so
// a failed write is logged and the previous position stays; after a crash
// the tailer may re-read up to one poll of lines.
type FileOffsets struct {
	st  Store
	log *slog.Logger

	mu   sync.Mutex
	last map[string]fileOffset
}

// NewFileOffsets returns offsets kept in st. logger may be nil.
func NewFileOffsets(st Store, logger *slog.Logger) *FileOffsets {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &FileOffsets{st: st, log: logger, last: map[string]fileOffset{}}
}

// Load returns the saved position of source.
func (o *FileOffsets) Load(source string) (inode uint64, offset int64, ok bool) {
	key := FileOffsetKey(source)
	if key == "" {
		return 0, 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), offsetTimeout)
	defer cancel()
	v, found, err := o.st.GetSetting(ctx, key)
	if err != nil {
		o.log.Warn("reading a saved file position failed; the tailer starts afresh", "source", source)
		return 0, 0, false
	}
	if !found {
		return 0, 0, false
	}
	var raw struct {
		Inode  *uint64 `json:"inode"`
		Offset *int64  `json:"offset"`
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(v)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil || dec.More() || raw.Inode == nil || raw.Offset == nil || *raw.Offset < 0 {
		o.log.Warn("a saved file position is unreadable and was ignored", "source", source)
		return 0, 0, false
	}
	fo := fileOffset{Inode: *raw.Inode, Offset: *raw.Offset}
	o.mu.Lock()
	o.last[source] = fo
	o.mu.Unlock()
	return fo.Inode, fo.Offset, true
}

// Save stores the position of source. Invalid ids and negative offsets are
// ignored.
func (o *FileOffsets) Save(source string, inode uint64, offset int64) {
	key := FileOffsetKey(source)
	if key == "" || offset < 0 {
		return
	}
	fo := fileOffset{Inode: inode, Offset: offset}
	o.mu.Lock()
	if prev, ok := o.last[source]; ok && prev == fo {
		o.mu.Unlock()
		return
	}
	o.mu.Unlock()
	b, _ := json.Marshal(fo) // two integers never fail
	ctx, cancel := context.WithTimeout(context.Background(), offsetTimeout)
	defer cancel()
	if err := o.st.PutSetting(ctx, key, string(b)); err != nil {
		o.log.Warn("saving a file position failed; the previous one stays", "source", source)
		return
	}
	o.mu.Lock()
	o.last[source] = fo
	o.mu.Unlock()
}
