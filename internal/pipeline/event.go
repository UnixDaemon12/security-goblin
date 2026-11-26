// Package pipeline processes bounded normalized security events offline.
package pipeline

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const MaxEventBytes = 4096

var ErrEvent = errors.New("invalid normalized event")

type Event struct {
	ID       string    `json:"id"`
	Subject  string    `json:"subject"`
	Kind     string    `json:"kind"`
	Observed time.Time `json:"observed"`
}

// Decode rejects unknown/duplicate fields, nested values and trailing input.
// Callers must bound transport framing before materializing a byte slice.
func Decode(raw []byte) (Event, error) {
	var e Event
	if len(raw) == 0 || len(raw) > MaxEventBytes {
		return e, ErrEvent
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return e, ErrEvent
	}
	fields := make(map[string]string, 4)
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return Event{}, ErrEvent
		}
		key, ok := k.(string)
		if !ok {
			return Event{}, ErrEvent
		}
		switch key {
		case "id", "subject", "kind", "observed":
		default:
			return Event{}, ErrEvent
		}
		if _, exists := fields[key]; exists {
			return Event{}, ErrEvent
		}
		var value string
		if err := d.Decode(&value); err != nil {
			return Event{}, ErrEvent
		}
		fields[key] = value
	}
	if _, err = d.Token(); err != nil {
		return Event{}, ErrEvent
	}
	if _, err = d.Token(); err != io.EOF {
		return Event{}, ErrEvent
	}
	if len(fields) != 4 {
		return Event{}, ErrEvent
	}
	e = Event{ID: fields["id"], Subject: fields["subject"], Kind: fields["kind"]}
	e.Observed, err = time.Parse(time.RFC3339Nano, fields["observed"])
	if err != nil || !validID(e.ID) || !validID(e.Subject) || e.Kind != "auth.failure" {
		return Event{}, ErrEvent
	}
	return e, nil
}
func validID(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
