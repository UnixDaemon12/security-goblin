package web

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/event"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Event search: normalized fields only, bounded and keyset-paginated. Raw
// lines are never shown here (only on an incident's evidence, to admins).

const (
	eventPageDefault = 100
	eventPageMax     = 500
)

var eventKinds = []string{string(event.AuthAttempt), string(event.AuthPrivilege), string(event.AccountChange),
	string(event.CredentialChange), string(event.ConfigChange), string(event.FirewallPacket), string(event.SessionEnd),
	string(event.ServiceState), string(event.SourceNotice)}

// eventQuery is the search as typed, for refilling the form.
type eventQuery struct {
	Source  string
	Kind    string
	Subject string
	Remote  string
	Since   string
	Until   string
	Limit   int
}

// parseWhen accepts an HTML datetime-local value ("2006-01-02T15:04",
// optional seconds) read as UTC, or RFC 3339. Years 2000..2199 only.
func parseWhen(v string) (time.Time, bool) {
	if len(v) > 40 {
		return time.Time{}, false
	}
	for _, layout := range []string{"2006-01-02T15:04", "2006-01-02T15:04:05", time.RFC3339} {
		if t, err := time.ParseInLocation(layout, v, time.UTC); err == nil {
			if t.Year() < 2000 || t.Year() > 2199 {
				return time.Time{}, false
			}
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// parseRemote accepts one address or a CIDR prefix and returns it in one
// canonical form (an address as itself, a prefix masked).
func parseRemote(v string) (string, bool) {
	if len(v) > 64 {
		return "", false
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		return a.Unmap().String(), true
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked().String(), true
	}
	return "", false
}

// ParseEventQuery turns the search's query string into a store filter.
// Every parameter may appear once; anything out of range is an error.
func ParseEventQuery(q url.Values, maxLimit int) (store.EventFilter, eventQuery, error) {
	f := store.EventFilter{Limit: min(eventPageDefault, maxLimit)}
	var eq eventQuery
	bad := false
	get := func(k string) string {
		v, err := oneParam(q, k)
		bad = bad || err != nil
		return v
	}
	src, kind, subj, remote, since, until, before, limit := get("source"), get("kind"), get("subject"), get("remote"),
		get("since"), get("until"), get("before"), get("limit")
	if bad {
		return f, eq, errBadQuery
	}
	if src != "" {
		if !event.ValidID(src) {
			return f, eventQuery{}, errBadQuery
		}
		f.Source, eq.Source = src, src
	}
	if kind != "" {
		if !event.ValidKind(event.Kind(kind)) {
			return f, eventQuery{}, errBadQuery
		}
		f.Kind, eq.Kind = event.Kind(kind), kind
	}
	if subj != "" {
		if len(subj) > event.MaxTextLen || !cleanQueryText(subj) {
			return f, eventQuery{}, errBadQuery
		}
		f.Subject, eq.Subject = subj, subj
	}
	if remote != "" {
		r, ok := parseRemote(remote)
		if !ok {
			return f, eventQuery{}, errBadQuery
		}
		f.Remote, eq.Remote = r, r
	}
	if since != "" {
		t, ok := parseWhen(since)
		if !ok {
			return f, eventQuery{}, errBadQuery
		}
		f.Since, eq.Since = t, since
	}
	if until != "" {
		t, ok := parseWhen(until)
		if !ok {
			return f, eventQuery{}, errBadQuery
		}
		f.Until, eq.Until = t, until
	}
	if !f.Since.IsZero() && !f.Until.IsZero() && !f.Since.Before(f.Until) {
		return f, eventQuery{}, errBadQuery
	}
	if before != "" {
		id, ok := ParseID(before)
		if !ok {
			return f, eventQuery{}, errBadQuery
		}
		f.BeforeID = id
	}
	if limit != "" {
		n, err := strconv.Atoi(limit)
		if err != nil || n < 1 || n > maxLimit || len(limit) > 4 {
			return f, eventQuery{}, errBadQuery
		}
		f.Limit = n
	}
	eq.Limit = f.Limit
	return f, eq, nil
}

func (eq eventQuery) values() url.Values {
	v := url.Values{}
	for k, val := range map[string]string{"source": eq.Source, "kind": eq.Kind, "subject": eq.Subject, "remote": eq.Remote,
		"since": eq.Since, "until": eq.Until} {
		if val != "" {
			v.Set(k, val)
		}
	}
	if eq.Limit != eventPageDefault {
		v.Set("limit", strconv.Itoa(eq.Limit))
	}
	return v
}

type eventsData struct {
	Query  eventQuery
	Rows   []evidenceRow
	Older  string
	Newest string
	// Partial: the search stopped at the store's per-request budget
	// before the page was full; Older continues it.
	Partial bool
	Kinds   []string
	Max     int
}

func (s *Server) eventsPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	f, eq, err := ParseEventQuery(r.URL.Query(), eventPageMax)
	if err != nil {
		s.messageFor(w, r, c, http.StatusBadRequest, "Events", "That search is not valid.")
		return
	}
	want := f.Limit
	if f.Limit < eventPageMax {
		f.Limit++ // one more to know whether an older page exists
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	pg, err := s.st.SearchEventsPage(ctx, f)
	if err != nil {
		s.messageFor(w, r, c, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	list := pg.Events
	d := eventsData{Query: eq, Kinds: eventKinds, Max: eventPageMax}
	switch {
	case len(list) > want || (len(list) == want && want == eventPageMax):
		list = list[:want]
		v := eq.values()
		v.Set("before", strconv.FormatInt(list[len(list)-1].RowID, 10))
		d.Older = "/events?" + v.Encode()
	case pg.Partial && pg.Next > 0:
		// Stopped early: every event from Next up was examined.
		d.Partial = true
		v := eq.values()
		v.Set("before", strconv.FormatInt(pg.Next, 10))
		d.Older = "/events?" + v.Encode()
	}
	if f.BeforeID > 0 {
		d.Newest = "/events?" + eq.values().Encode()
	}
	d.Rows = make([]evidenceRow, 0, len(list))
	for _, e := range list {
		d.Rows = append(d.Rows, evidenceRowOf(e, false))
	}
	p := s.newPage(r, c, "Events")
	p.Nav, p.Data = "events", d
	s.render(w, r, http.StatusOK, "events", p)
}
