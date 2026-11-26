package intake

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/event"
)

// Reasons given to FileConfig.OnLost when a file is counted CountDropped.
const (
	LostNotPersisted = "stopped_unsaved"  // stopped with no queue store to resume from
	LostPathChanged  = "path_changed"     // the saved chain belongs to another path
	LostRotatedGone  = "rotated_gone"     // a saved file no longer exists (or is unreadable)
	LostTruncated    = "truncated"        // a saved file is shorter than its saved offset
	LostQueueFull    = "queue_full"       // more saved files than the queue holds
	LostUnqueued     = "unqueued_rotated" // a file rotated away before it could be queued
)

// QueuedFile is one file of a resume chain.
type QueuedFile struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

// ResumeQueue is a file tailer's resume chain: the rotated-away file it was
// reading (first) and the files queued behind it, oldest first. PathHash
// ties it to the tailed path.
type ResumeQueue struct {
	PathHash string       `json:"path"`
	Files    []QueuedFile `json:"files"`
}

// MaxResumeFiles bounds a chain: the current file plus the queued ones.
const MaxResumeFiles = maxPendingFiles + 1

// QueueStore persists resume chains. LoadQueue reports found when
// something is stored for source, even if it is unusable (then Files is
// empty), so the tailer clears it; a read error is not found (kept). SaveQueue with no Files clears the
// chain and reports whether the write succeeded.
type QueueStore interface {
	LoadQueue(source string) (q ResumeQueue, found bool)
	SaveQueue(source string, q ResumeQueue) bool
}

// PathHash is the hash stored with a chain to tie it to path.
func PathHash(path string) string {
	sum := sha256.Sum256([]byte(path))
	return hex.EncodeToString(sum[:16])
}

// SettingsStore is the part of the store a SettingsQueue needs.
type SettingsStore interface {
	GetSetting(ctx context.Context, key string) (string, bool, error)
	PutSetting(ctx context.Context, key, value string) error
}

// FileQueuePrefix starts the settings key of a file source's resume chain.
const FileQueuePrefix = "file.queue."

// fileQueueHashed starts the key of a source id that is not a valid
// settings key; it differs from FileQueuePrefix at its 11th byte.
const fileQueueHashed = "file.queue-h."

const queueTimeout = 5 * time.Second

// FileQueueKey is the settings key holding source's resume chain ("" for
// an invalid id).
func FileQueueKey(source string) string {
	if !event.ValidID(source) {
		return ""
	}
	if k := FileQueuePrefix + source; validKey(k) {
		return k
	}
	sum := sha256.Sum256([]byte(source))
	return fileQueueHashed + hex.EncodeToString(sum[:16])
}

// validKey mirrors the store's settings key rule.
func validKey(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// SettingsQueue keeps resume chains in store settings as JSON. An empty
// value means no chain. Anything unreadable (bad JSON, unknown fields, too
// many files, a negative offset, a read error) is "found but empty": the
// tailer resumes nothing from it and clears it; it never guesses.
type SettingsQueue struct {
	st  SettingsStore
	log *slog.Logger
}

// NewSettingsQueue returns chains kept in st. logger may be nil.
func NewSettingsQueue(st SettingsStore, logger *slog.Logger) *SettingsQueue {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &SettingsQueue{st: st, log: logger}
}

// LoadQueue implements QueueStore.
func (q *SettingsQueue) LoadQueue(source string) (ResumeQueue, bool) {
	key := FileQueueKey(source)
	if key == "" {
		return ResumeQueue{}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), queueTimeout)
	defer cancel()
	v, found, err := q.st.GetSetting(ctx, key)
	if err != nil {
		// Kept for the next start: a read error is not a reason to clear it.
		q.log.Warn("reading a saved rotation queue failed; queued files are not resumed", "source", source)
		return ResumeQueue{}, false
	}
	if !found || v == "" {
		return ResumeQueue{}, false
	}
	var rq ResumeQueue
	dec := json.NewDecoder(bytes.NewReader([]byte(v)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rq); err != nil || dec.More() || len(rq.Files) > MaxResumeFiles || len(rq.PathHash) != 32 {
		q.log.Warn("a saved rotation queue is unreadable and was ignored", "source", source)
		return ResumeQueue{}, true
	}
	for _, f := range rq.Files {
		if f.Offset < 0 {
			q.log.Warn("a saved rotation queue is unreadable and was ignored", "source", source)
			return ResumeQueue{}, true
		}
	}
	return rq, true
}

// SaveQueue implements QueueStore.
func (q *SettingsQueue) SaveQueue(source string, rq ResumeQueue) bool {
	key := FileQueueKey(source)
	if key == "" || len(rq.Files) > MaxResumeFiles {
		return false
	}
	v := ""
	if len(rq.Files) > 0 {
		b, err := json.Marshal(rq)
		if err != nil {
			return false
		}
		v = string(b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), queueTimeout)
	defer cancel()
	if err := q.st.PutSetting(ctx, key, v); err != nil {
		q.log.Warn("saving a rotation queue failed; the previous one stays", "source", source)
		return false
	}
	return true
}
