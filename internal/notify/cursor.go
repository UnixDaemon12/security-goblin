package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
)

// ErrCursor means the persisted cursor (setting notify.cursor) is unreadable.
// The notifier then sends nothing until an admin calls ResetCursor; it never
// guesses a position (which could skip or flood events).
var ErrCursor = errors.New("notification cursor unreadable")

// maxCursorLen bounds the stored cursor text.
const maxCursorLen = 1024

// doneAll marks "every event at time W is done" in a version 1 cursor's WID.
const doneAll = math.MaxInt64

// Cursor versions. Version 1 (time watermark W/WID/WTy) is read once and
// upgraded to version 2 (change-feed sequences FS/SS); only version 2 is
// written.
const (
	cursorV1 = 1
	cursorV2 = 2
)

// cursor is the durable delivery position, stored as JSON in the setting
// notify.cursor. Nothing past an undelivered event is ever marked done.
//
//   - ID: every incident with id <= ID has had its "opened" event handled.
//   - FS/SS: every finding (FS) and status change (SS) with a change-feed
//     sequence at or below it was examined and its events handled.
//   - W/WID/WTy: version 1 only (update events ordered by time, incident
//     id and type; every one <= (W, WID, WTy) handled).
//   - Head/First/Tries/Next: retry state of the event at the head of the
//     queue (persisted so backoff and the 24 h give-up survive restarts).
type cursor struct {
	V      int    `json:"v"`
	Lin    string `json:"lin"` // store lineage; a restored or replaced database resets the cursor
	ID     int64  `json:"id"`
	FS     int64  `json:"fs,omitempty"`
	SS     int64  `json:"ss,omitempty"`
	W      int64  `json:"w,omitempty"`
	WID    int64  `json:"wid,omitempty"`
	WTy    uint8  `json:"wty,omitempty"`
	HeadID int64  `json:"hid,omitempty"`
	HeadTy uint8  `json:"hty,omitempty"`
	First  int64  `json:"first,omitempty"`
	Tries  int    `json:"tries,omitempty"`
	Next   int64  `json:"next,omitempty"`
}

func (c cursor) valid() bool {
	common := validLineage(c.Lin) && c.ID >= 0 && c.HeadID >= 0 && c.HeadTy <= uint8(evReopened) && c.First >= 0 &&
		c.Tries >= 0 && c.Tries <= 1_000_000 && c.Next >= 0
	switch c.V {
	case cursorV1:
		return common && c.FS == 0 && c.SS == 0 && c.W >= 0 && c.WID >= 0 && (c.WTy <= uint8(evReopened) || c.WTy == 255)
	case cursorV2:
		return common && c.FS >= 0 && c.SS >= 0 && c.W == 0 && c.WID == 0 && c.WTy == 0
	}
	return false
}

func decodeCursor(s string) (cursor, error) {
	var c cursor
	if len(s) == 0 || len(s) > maxCursorLen {
		return c, ErrCursor
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || dec.More() || !c.valid() {
		return cursor{}, ErrCursor
	}
	return c, nil
}

func (c cursor) encode() string {
	b, _ := json.Marshal(c) // fixed struct of integers: cannot fail
	return string(b)
}

// evKey orders update events: Seq is the change-feed sequence of the
// finding (escalated) or status change (reopened) behind the event.
type evKey struct {
	Seq int64
	ID  int64
	Typ evType
}

func (a evKey) less(b evKey) bool {
	if a.Seq != b.Seq {
		return a.Seq < b.Seq
	}
	if a.ID != b.ID {
		return a.ID < b.ID
	}
	return a.Typ < b.Typ
}

func (c *cursor) clearRetry() { c.HeadID, c.HeadTy, c.First, c.Tries, c.Next = 0, 0, 0, 0, 0 }

func validLineage(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}
