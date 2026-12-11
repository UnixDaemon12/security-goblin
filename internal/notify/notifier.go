// Package notify sends outbound incident notifications to one configured
// webhook (generic signed JSON, or ntfy-style text), durably and at least
// once, without an outbox table.
//
// # Delivery model
//
// The notifier derives its work from the store on every tick: incidents with
// an id above the cursor are "opened" events; the store's change feed
// (store.Changes: findings and status changes in commit order, read by
// primary key) yields "escalated" (a finding raised an announced, unresolved
// incident's severity) and "reopened" (resolved -> open/acknowledged)
// events. The cursor (setting notify.cursor) holds the last opened id and
// the last examined finding and status-change sequences; it only moves past
// an event once it was delivered, suppressed (snoozed), or given up after
// 24 h (with an audit entry "notify.giveup"), and never past a sequence that
// was not examined. Sequences are assigned in commit order, so a long store
// transaction cannot commit a change behind the cursor (no time watermark).
// A crash between delivery and cursor write repeats that event; each
// delivery carries a deterministic X-SG-Delivery id so receivers can drop
// repeats; the signature's v2 field covers that id (see SignDelivery), so a
// captured request cannot be resent under a new id.
//
// Snoozed incidents are not notified (their events are counted as
// suppressed and passed over). A finding that raises a snoozed incident's
// severity ends the snooze in the store, so that escalation is announced.
//
// # Health
//
// With Config.Health set, the notifier also sends a signed "health.full",
// "health.degraded" or "health.recovered" event when the engine's state
// changes into or out of full or degraded: one per state change, at most one
// per HealthEvery per reason, fixed text only (see docs/notifications.md).
// A change that the per-reason limit holds back is sent when the limit
// allows if the state still holds; a state that changes back before then is
// not sent at all.
//
// # Safety
//
// One URL, sealed in the vault (Secrets name "notify.url": chat webhook URLs
// carry a token in the path) and validated by ValidateURL; https unless
// notify.allow_http=1 and
// the host is loopback/private. No proxy from the environment, no redirects,
// 5 s connect and 10 s total timeouts, response bodies read to at most
// 64 KiB and discarded, and a connect-time address check against DNS
// rebinding. Payloads hold no subjects, addresses, hostnames, raw text or
// notes unless notify.include_details=1 (then subject and remote_addr only).
// At most RateLimit POSTs per minute; a backlog above the remaining budget is
// collapsed into one summary message.
package notify

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Settings and secret names.
const (
	SecretURL             = "notify.url"             // vault name: chat webhook URLs carry a token in the path
	SettingFormat         = "notify.format"          // "json" (default) or "ntfy"
	SettingIncludeDetails = "notify.include_details" // "1" adds subject and remote_addr
	SettingAllowHTTP      = "notify.allow_http"      // "1" permits http to loopback/private hosts
	SettingCursor         = "notify.cursor"
	SecretName            = "webhook.secret"
	MinSecretLen          = 32
)

// Policy values.
const (
	RateLimit       = 30
	RateWindow      = time.Minute
	MinBackoff      = time.Minute
	MaxBackoff      = time.Hour
	GiveUpAfter     = 24 * time.Hour
	MaxResponseBody = 64 << 10
	ConnectTimeout  = 5 * time.Second
	TotalTimeout    = 10 * time.Second
	DefaultInterval = 30 * time.Second
	// ChangePage bounds the findings and the status changes read from the
	// change feed per tick. A fuller feed is read on the following ticks
	// (Run ticks again at once when the tick moved the cursor; when the
	// rate limit held it, Run waits until the oldest send leaves the
	// window); Status().ScanTruncated counts such ticks.
	ChangePage = store.MaxChangePage
	// minRateWait is the shortest wait Run takes after a rate-limited tick.
	minRateWait = time.Second
	// HealthEvery bounds health events per reason.
	HealthEvery = 15 * time.Minute
	// MaxOpenedScan bounds new incidents read per tick; beyond it the
	// backlog is sent as one truncated summary.
	MaxOpenedScan = 5000
	maxReported   = 4096
	pageSize      = 200
)

// Errors returned by Test and recorded in Status (fixed vocabulary, never
// holding the URL or secret).
var (
	ErrDisabled    = errors.New("notifications are not configured")
	ErrNoSecret    = errors.New("webhook secret missing or shorter than 32 bytes")
	ErrFormat      = errors.New("notification format unknown")
	ErrRateLimited = errors.New("notification rate limit reached")
	ErrDelivery    = errors.New("delivery failed")
)

type deliveryError string

func (e deliveryError) Error() string { return ErrDelivery.Error() + ": " + string(e) }
func (e deliveryError) Unwrap() error { return ErrDelivery }

// Secrets gives the notifier read access to sealed secrets (vault.Store).
type Secrets interface {
	Get(name string) (string, bool)
}

// Config configures a Notifier.
type Config struct {
	Store    store.Store
	Secrets  Secrets
	Health   Health           // optional: engine state for health events
	Now      func() time.Time // nil = time.Now
	Interval time.Duration    // Run's poll interval; 0 = DefaultInterval
	RootCAs  *x509.CertPool   // nil = system roots
}

// Health reports the ingest engine's state: engine.Status().State and
// Reason ("ok", "full", "degraded", ...). Only "ok", "full" and "degraded"
// are acted on; the reason is mapped to a fixed code and never sent as is.
type Health interface {
	HealthState() (state, reason string)
}

// Status is the notifier state for the UI. Counters are since process start.
type Status struct {
	Enabled       bool
	Format        string
	Target        string // scheme://host[:port] only; never the path or query
	State         string // "disabled", "idle", "ok", "retrying", "rate-limited", "error"
	LastError     string
	Sent          uint64 // successful POSTs (events, summaries, tests)
	Failed        uint64 // failed POST attempts ("notify.fail")
	Suppressed    uint64 // events passed over because the incident was snoozed
	Collapsed     uint64 // events folded into summaries
	GaveUp        uint64 // events dropped after GiveUpAfter (audited)
	ScanTruncated uint64 // ticks whose change-feed page was full (the rest follows next tick)
	HealthSent    uint64 // health events delivered
	Pending       int    // events found on the last tick that were not yet handled
	Attempts      int    // consecutive failed attempts for the head event
	NextAttempt   time.Time
	LastSuccess   time.Time
	LastFailure   time.Time
	CursorID      int64
	FindingSeq    int64  // change-feed position: last examined finding
	StatusSeq     int64  // change-feed position: last examined status change
	Health        string // last health state announced: "ok", "full:<code>" or "degraded:<code>"
	// CursorUnreadable is set while delivery is stopped because the saved
	// position is unreadable (ErrCursor); ResetCursor is the way out.
	CursorUnreadable bool
}

// Notifier delivers incident notifications. Create with New; run Run in one
// goroutine; Wake, Test, Status and ResetCursor are safe to call concurrently.
type Notifier struct {
	st       store.Store
	sec      Secrets
	now      func() time.Time
	interval time.Duration
	clients  [2]*http.Client // [0] https/any, [1] http (private destinations only)
	wake     chan struct{}

	health Health

	tickMu sync.Mutex // serializes Tick and ResetCursor

	mu       sync.Mutex
	sends    []time.Time
	reported map[int64]detect.Severity // severity last announced per incident (dup-escalation guard)
	stat     Status
	limited  time.Time   // when the rate window next frees a send after a rate-limited tick (zero = not limited)
	h        healthState // guarded by tickMu
	// unsaved is a cursor that moved past delivered events but could not be
	// written (guarded by tickMu). Until it is written nothing is delivered,
	// so a store that keeps failing writes never causes repeated posts.
	unsaved *cursor
}

// New returns a Notifier. Store and Secrets are required.
func New(cfg Config) (*Notifier, error) {
	if cfg.Store == nil || cfg.Secrets == nil {
		return nil, errors.New("notify: store and secrets are required")
	}
	n := &Notifier{st: cfg.Store, sec: cfg.Secrets, health: cfg.Health, now: cfg.Now, interval: cfg.Interval,
		wake: make(chan struct{}, 1), reported: map[int64]detect.Severity{}, h: newHealthState()}
	if n.now == nil {
		n.now = time.Now
	}
	if n.interval <= 0 {
		n.interval = DefaultInterval
	}
	n.stat.Health = healthOK
	n.clients[0] = newClient(false, cfg.RootCAs)
	n.clients[1] = newClient(true, cfg.RootCAs)
	n.stat.State = "disabled"
	return n, nil
}

func newClient(requirePrivate bool, roots *x509.CertPool) *http.Client {
	d := &net.Dialer{Timeout: ConnectTimeout, KeepAlive: 30 * time.Second, Control: dialControl(requirePrivate)}
	tr := &http.Transport{
		Proxy:                  nil, // never from the environment
		DialContext:            d.DialContext,
		TLSHandshakeTimeout:    ConnectTimeout,
		ResponseHeaderTimeout:  TotalTimeout,
		MaxResponseHeaderBytes: 16 << 10,
		MaxIdleConns:           2,
		MaxIdleConnsPerHost:    2,
		IdleConnTimeout:        90 * time.Second,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		ForceAttemptHTTP2:      true,
	}
	return &http.Client{Transport: tr, Timeout: TotalTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Close releases idle connections.
func (n *Notifier) Close() {
	for _, c := range n.clients {
		c.CloseIdleConnections()
	}
}

// Wake asks Run to tick now (for example after a batch opened incidents).
func (n *Notifier) Wake() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

// Run ticks until ctx is done. Tick errors are recorded in Status. It waits
// Interval between ticks, or less after a rate-limited tick (until the
// oldest send leaves the window, at least minRateWait), and ticks at once on
// Wake.
func (n *Notifier) Run(ctx context.Context) error {
	t := time.NewTimer(n.interval)
	defer t.Stop()
	for {
		_ = n.Tick(ctx)
		t.Reset(n.nextWait())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		case <-n.wake:
		}
	}
}

// nextWait is Run's wait after a tick: Interval, or until the rate window
// frees a send when the tick was rate-limited (bounded to
// [minRateWait, Interval]). It clears the rate-limited mark.
func (n *Notifier) nextWait() time.Duration {
	n.mu.Lock()
	until := n.limited
	n.limited = time.Time{}
	n.mu.Unlock()
	if until.IsZero() {
		return n.interval
	}
	return min(max(until.Sub(n.now()), minRateWait), n.interval)
}

// rateLimited records a tick held by the rate limit and when the window
// frees its oldest send.
func (n *Notifier) rateLimited(now time.Time) {
	n.mu.Lock()
	n.budgetLocked(now)
	n.limited = now.Add(RateWindow)
	if len(n.sends) > 0 {
		n.limited = n.sends[0].Add(RateWindow)
	}
	n.stat.State, n.stat.LastError = "rate-limited", ErrRateLimited.Error()
	n.mu.Unlock()
}

// Status returns a snapshot.
func (n *Notifier) Status() Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.stat
}

// ---- configuration ----

type target struct {
	u       *url.URL
	format  Format
	details bool
	secret  []byte
}

func (t target) origin() string { return t.u.Scheme + "://" + t.u.Host }

func (n *Notifier) setting(ctx context.Context, key string) (string, error) {
	v, ok, err := n.st.GetSetting(ctx, key)
	if err != nil || !ok {
		return "", err
	}
	return v, nil
}

// loadTarget reads the settings and the sealed URL and secret. enabled is
// false when no URL is configured. The URL is read only from Secrets (the
// vault), never from plain store settings.
func (n *Notifier) loadTarget(ctx context.Context) (t target, enabled bool, err error) {
	raw, ok := n.sec.Get(SecretURL)
	if !ok || raw == "" {
		return t, false, nil
	}
	allow, err := n.setting(ctx, SettingAllowHTTP)
	if err != nil {
		return t, true, err
	}
	if t.u, err = ValidateURL(raw, allow == "1"); err != nil {
		return t, true, err
	}
	f, err := n.setting(ctx, SettingFormat)
	if err != nil {
		return t, true, err
	}
	switch Format(f) {
	case "", FormatJSON:
		t.format = FormatJSON
	case FormatNtfy:
		t.format = FormatNtfy
	default:
		return t, true, ErrFormat
	}
	d, err := n.setting(ctx, SettingIncludeDetails)
	if err != nil {
		return t, true, err
	}
	t.details = d == "1"
	sec, ok := n.sec.Get(SecretName)
	if !ok || len(sec) < MinSecretLen {
		return t, true, ErrNoSecret
	}
	t.secret = []byte(sec)
	return t, true, nil
}

// ---- cursor persistence ----

func (n *Notifier) loadCursor(ctx context.Context) (cursor, bool, error) {
	v, ok, err := n.st.GetSetting(ctx, SettingCursor)
	if err != nil || !ok {
		return cursor{}, false, err
	}
	c, err := decodeCursor(v)
	if err != nil || c.V == cursorV2 {
		return c, true, err
	}
	// A time-based position from an older build: every change recorded up
	// to its watermark was handled (at a partly handled instant, the
	// changes of that instant are examined again: at least once).
	at := c.W
	if c.WID != doneAll {
		at--
	}
	t := time.Unix(0, max(at, 0))
	// At least once: start below every row recorded after the watermark,
	// even rows given smaller times by a backward clock step after higher
	// ids were recorded at later times.
	m, err := n.st.ChangeMarks(ctx, t)
	if err != nil {
		return cursor{}, true, err
	}
	c.V, c.FS, c.SS, c.W, c.WID, c.WTy = cursorV2, m.FindingFloor, m.StatusFloor, 0, 0, 0
	return c, true, nil
}

func (n *Notifier) saveCursor(ctx context.Context, c cursor) error {
	if err := n.st.PutSetting(ctx, SettingCursor, c.encode()); err != nil {
		return err
	}
	n.mu.Lock()
	n.stat.CursorID, n.stat.FindingSeq, n.stat.StatusSeq = c.ID, c.FS, c.SS
	n.stat.Attempts = c.Tries
	n.stat.NextAttempt = time.Time{}
	if c.Next > 0 {
		n.stat.NextAttempt = time.Unix(0, c.Next)
	}
	n.mu.Unlock()
	return nil
}

// persist writes c. On failure c is kept in memory (unsaved) and the state
// is "error": Tick then retries the write first and delivers nothing until
// it succeeds, so delivered events are not posted again on every tick.
func (n *Notifier) persist(ctx context.Context, c cursor) error {
	if err := n.saveCursor(ctx, c); err != nil {
		n.unsaved = &c
		n.setState("error", err)
		return err
	}
	n.unsaved = nil
	return nil
}

// freshCursor starts after everything currently in the store: history is not
// announced when notifications are first set up or the database changes.
// All three positions come from one snapshot, so an incident committed
// while they are read is either behind all of them or ahead of all of them
// (and then announced).
func (n *Notifier) freshCursor(ctx context.Context, now time.Time) (cursor, error) {
	c := cursor{V: cursorV2, Lin: n.st.Lineage()}
	m, err := n.st.ChangeMarks(ctx, time.Time{})
	if err != nil {
		return c, err
	}
	c.ID, c.FS, c.SS = m.IncidentHigh, m.FindingHigh, m.StatusHigh
	return c, nil
}

type actorAddrKey struct{}

// WithActorAddr returns ctx carrying the client address of the person who
// asked for a change, for the audit row ResetCursor writes. addr is the
// address text as the web layer audits it ("" when unknown).
func WithActorAddr(ctx context.Context, addr string) context.Context {
	return context.WithValue(ctx, actorAddrKey{}, addr)
}

// ActorAddr returns the address WithActorAddr stored in ctx, or "".
func ActorAddr(ctx context.Context) string {
	a, _ := ctx.Value(actorAddrKey{}).(string)
	return a
}

// ResetCursor discards the delivery position (and retry state) and starts
// after everything currently stored. It is the admin's way out of
// ErrCursor; it is audited as "notify.reset", with the address from
// WithActorAddr when ctx carries one.
func (n *Notifier) ResetCursor(ctx context.Context, actor string) error {
	n.tickMu.Lock()
	defer n.tickMu.Unlock()
	c, err := n.freshCursor(ctx, n.now())
	if err != nil {
		return err
	}
	if err := n.st.Audit(ctx, store.AuditEntry{Actor: actor, Addr: ActorAddr(ctx), Action: "notify.reset", Target: "notify.cursor"}); err != nil {
		return err
	}
	if err := n.saveCursor(ctx, c); err != nil {
		return err
	}
	n.unsaved = nil
	n.setState("idle", nil)
	return nil
}

// ---- rate limiting ----

func (n *Notifier) budgetLocked(now time.Time) int {
	cut := now.Add(-RateWindow)
	i := 0
	for i < len(n.sends) && !n.sends[i].After(cut) {
		i++
	}
	n.sends = n.sends[i:]
	return RateLimit - len(n.sends)
}

func (n *Notifier) budget(now time.Time) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.budgetLocked(now)
}

// take reserves one send in the window; false when the window is full.
func (n *Notifier) take(now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.budgetLocked(now) <= 0 {
		return false
	}
	n.sends = append(n.sends, now)
	return true
}

// ---- delivery ----

func (n *Notifier) post(ctx context.Context, t target, m message, delivery string) error {
	ctx, cancel := context.WithTimeout(ctx, TotalTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.u.String(), bytesReader(m.Body))
	if err != nil {
		return deliveryError("request")
	}
	// The signature's v2 field covers the delivery id, so it must be the
	// exact value sent in X-SG-Delivery.
	sig, err := SignDelivery(t.secret, n.now().Unix(), delivery, m.Body)
	if err != nil {
		return deliveryError("request")
	}
	h := req.Header
	h.Set("Content-Type", m.ContentType)
	h.Set("User-Agent", "SecurityGoblin-Notify/1")
	h.Set(HeaderSignature, sig)
	h.Set(HeaderDelivery, delivery)
	h.Set(HeaderEvent, m.Type)
	if t.format == FormatNtfy {
		h.Set("Title", m.Title)
		h.Set("Priority", strconv.Itoa(m.Priority))
		h.Set("Tags", m.Tags)
	}
	client := n.clients[0]
	if t.u.Scheme == "http" {
		client = n.clients[1]
	}
	resp, err := client.Do(req)
	if err != nil {
		return classify(err)
	}
	defer resp.Body.Close()
	// Read at most MaxResponseBody and discard; a longer body is cut off by
	// closing the connection.
	_, _ = copyDiscard(resp.Body, MaxResponseBody)
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return deliveryError("redirect refused")
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return deliveryError("HTTP status " + strconv.Itoa(resp.StatusCode))
	}
	return nil
}

func classify(err error) error {
	var cv *tls.CertificateVerificationError
	var ne net.Error
	switch {
	case errors.Is(err, errDialRefused):
		return deliveryError("destination address refused")
	case errors.As(err, &cv):
		return deliveryError("TLS certificate not trusted")
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return deliveryError("timeout")
	}
	return deliveryError("connection failed")
}

func (n *Notifier) recordResult(err error, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err == nil {
		n.stat.Sent++
		n.stat.LastSuccess = now
		n.stat.State, n.stat.LastError = "ok", ""
		return
	}
	n.stat.Failed++
	n.stat.LastFailure = now
	n.stat.State, n.stat.LastError = "retrying", err.Error()
}

func (n *Notifier) setState(state string, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.stat.State = state
	n.stat.LastError = ""
	n.stat.CursorUnreadable = errors.Is(err, ErrCursor)
	if err != nil {
		n.stat.LastError = err.Error()
	}
}

// Test sends a fixed test payload to the configured URL, signed like every
// delivery. It counts against the rate limit and does not move the cursor.
func (n *Notifier) Test(ctx context.Context) error {
	t, enabled, err := n.loadTarget(ctx)
	if !enabled && err == nil {
		return ErrDisabled
	}
	if err != nil {
		return err
	}
	now := n.now()
	if !n.take(now) {
		return ErrRateLimited
	}
	m, err := renderTest(t.format, now)
	if err != nil {
		return err
	}
	var id [16]byte
	_, _ = rand.Read(id[:])
	err = n.post(ctx, t, m, hex.EncodeToString(id[:]))
	n.mu.Lock()
	if err == nil {
		n.stat.Sent++
		n.stat.LastSuccess = now
	} else {
		n.stat.Failed++
		n.stat.LastFailure = now
	}
	n.mu.Unlock()
	return err
}

// ---- tick ----

type item struct {
	typ        evType
	inc        store.IncidentSummary
	key        evKey // update events only
	suppressed bool
}

func (it item) id() string { return itoa(it.inc.ID) + ":" + it.typ.String() + ":" + itoa(it.key.Seq) }

// Tick runs one delivery pass: it handles queued events in order until one
// fails (then backs off), the queue is empty, or the rate limit collapses the
// rest into a summary.
func (n *Notifier) Tick(ctx context.Context) error {
	n.tickMu.Lock()
	defer n.tickMu.Unlock()
	t, enabled, err := n.loadTarget(ctx)
	n.mu.Lock()
	n.stat.Enabled = enabled
	n.stat.Target, n.stat.Format = "", ""
	if enabled && t.u != nil {
		n.stat.Target, n.stat.Format = t.origin(), string(t.format)
	}
	n.mu.Unlock()
	if !enabled {
		n.setState("disabled", err)
		return err
	}
	if err != nil {
		n.setState("error", err)
		return err
	}
	now := n.now()
	n.healthTick(ctx, t, now)
	if n.unsaved != nil {
		// A position past delivered events was not written: write it before
		// delivering anything (without it the same events would be posted
		// again on every tick while the store refuses writes).
		if err := n.persist(ctx, *n.unsaved); err != nil {
			return err
		}
	}
	cur, found, err := n.loadCursor(ctx)
	if err != nil {
		n.setState("error", err)
		return err
	}
	if found && cur.Lin != n.st.Lineage() {
		// A restored or different database: old ids mean nothing here.
		_ = n.st.Audit(ctx, store.AuditEntry{Actor: "system", Action: "notify.reset", Target: "notify.cursor", Detail: "lineage changed"})
		found = false
	}
	if !found {
		c, err := n.freshCursor(ctx, now)
		if err == nil {
			err = n.saveCursor(ctx, c)
		}
		if err != nil {
			n.setState("error", err)
			return err
		}
		n.setState("idle", nil)
		return nil
	}
	if cur.rebase(now) {
		// The wall clock stepped back since the retry state was written.
		// Without the repair every incident event would wait until real
		// time reached the old deadline (RC-ENG-1). Best effort: the
		// repaired state is used whether or not the audit is recorded.
		_ = n.st.Audit(ctx, store.AuditEntry{Actor: "system", Action: "notify.clock_step", Target: "notify.cursor",
			Detail: "retry deadline beyond the backoff limit or streak start in the future; retrying now"})
		// Written at once, so the step is repaired (and audited) once.
		if err := n.persist(ctx, cur); err != nil {
			return err
		}
	}
	if cur.Next > now.UnixNano() {
		n.mu.Lock()
		n.stat.NextAttempt, n.stat.Attempts = time.Unix(0, cur.Next), cur.Tries
		n.mu.Unlock()
		return nil
	}
	ch, err := n.st.Changes(ctx, cur.FS, cur.SS, ChangePage)
	if err != nil {
		n.setState("error", err)
		return err
	}
	updates := n.updates(cur, ch, now)
	opened, overflow, err := n.collectOpened(ctx, cur, now)
	if err != nil {
		n.setState("error", err)
		return err
	}
	more := ch.FindingsMore || ch.StatusMore
	if more {
		n.mu.Lock()
		n.stat.ScanTruncated++
		n.mu.Unlock()
	}
	queue := append(updates, opened...)
	moved, err := n.deliver(ctx, t, cur, queue, overflow, high{ch.FindingsHigh, ch.StatusHigh}, now)
	if err == nil && more && moved {
		// Read the rest of the feed now, not one interval later. Only after
		// progress: a tick held by the rate limit waits for the window
		// (Run's nextWait) instead of spinning.
		n.Wake()
	}
	return err
}

// high is the change-feed position examined by this tick.
type high struct{ fs, ss int64 }

// updates derives the update events of one change-feed page: at most one
// escalation (the latest raise; the payload carries the current severity)
// and one reopen per incident. An incident above the cursor's opened id is
// skipped (its "opened" event, read after this page, carries its current
// state), as are resolved or deleted incidents and raises already announced
// at the current severity. Events are in (sequence, incident, type) order.
func (n *Notifier) updates(cur cursor, ch store.Changes, now time.Time) []item {
	n.mu.Lock()
	reported := make(map[int64]detect.Severity, len(n.reported))
	for k, v := range n.reported {
		reported[k] = v
	}
	n.mu.Unlock()
	esc := map[int64]int64{} // incident -> latest raising sequence
	for _, f := range ch.Findings {
		if f.Raised && f.IncidentID <= cur.ID {
			esc[f.IncidentID] = f.Seq
		}
	}
	reo := map[int64]int64{}
	for _, c := range ch.Status {
		if c.From == store.StatusResolved && c.To != store.StatusResolved && c.IncidentID <= cur.ID {
			reo[c.IncidentID] = c.Seq
		}
	}
	var out []item
	for id, seq := range esc {
		inc, ok := ch.Incidents[id]
		if !ok || inc.Status == store.StatusResolved {
			continue
		}
		if rep, ok := reported[id]; ok && inc.Severity <= rep {
			continue
		}
		out = append(out, item{typ: evEscalated, inc: inc, key: evKey{seq, id, evEscalated}, suppressed: inc.SnoozedUntil.After(now)})
	}
	for id, seq := range reo {
		inc, ok := ch.Incidents[id]
		if !ok || inc.Status == store.StatusResolved {
			continue
		}
		out = append(out, item{typ: evReopened, inc: inc, key: evKey{seq, id, evReopened}, suppressed: inc.SnoozedUntil.After(now)})
	}
	slices.SortFunc(out, func(a, b item) int {
		switch {
		case a.key.less(b.key):
			return -1
		case b.key.less(a.key):
			return 1
		}
		return 0
	})
	return out
}

func (n *Notifier) collectOpened(ctx context.Context, cur cursor, now time.Time) ([]item, bool, error) {
	var got []store.IncidentSummary // newest first
	before := int64(0)
	for {
		page, err := n.st.ListIncidents(ctx, store.IncidentFilter{Before: before, Limit: pageSize, IncludeSnoozed: true})
		if err != nil {
			return nil, false, err
		}
		for _, is := range page {
			if is.ID <= cur.ID {
				return openedItems(got, now), false, nil
			}
			got = append(got, is)
			if len(got) >= MaxOpenedScan {
				return openedItems(got, now), true, nil
			}
		}
		if len(page) < pageSize {
			return openedItems(got, now), false, nil
		}
		before = page[len(page)-1].ID
	}
}

func openedItems(got []store.IncidentSummary, now time.Time) []item {
	out := make([]item, 0, len(got))
	for i := len(got) - 1; i >= 0; i-- {
		out = append(out, item{typ: evOpened, inc: got[i], suppressed: got[i].SnoozedUntil.After(now)})
	}
	return out
}

func advance(c *cursor, it item) {
	switch it.typ {
	case evOpened:
		c.ID = max(c.ID, it.inc.ID)
	case evEscalated:
		c.FS = max(c.FS, it.key.Seq)
	case evReopened:
		c.SS = max(c.SS, it.key.Seq)
	}
}

// advanceTo moves past every change examined by this tick; it is called
// only once every event of the tick was handled.
func advanceTo(c *cursor, h high) {
	c.FS, c.SS = max(c.FS, h.fs), max(c.SS, h.ss)
}

// rebase repairs retry state written under a wall clock that was ahead of
// the current one (a backward clock step, RC-ENG-1). A deadline more than
// MaxBackoff ahead cannot come from backoff (every deadline is at most
// MaxBackoff after the attempt that set it), so it is moved to now; the
// streak keeps the time it had already spent, measured in the old clock's
// frame and bounded by GiveUpAfter, so the give-up neither restarts from
// zero nor waits for real time to catch up. A streak start in the future is
// treated as now. It reports a step worth recording: a moved deadline, or a
// streak start more than stepSlack in the future (a smaller backward
// adjustment is repaired silently).
func (c *cursor) rebase(now time.Time) bool {
	n := now.UnixNano()
	stepped := false
	if c.Next > n+int64(MaxBackoff) {
		prev := c.Next - int64(backoff(c.Tries)) // the failed attempt that set Next, old frame
		spent := min(max(prev-c.First, 0), int64(GiveUpAfter))
		c.First = max(n-spent, 1)
		c.Next = n
		stepped = true
	}
	if c.First > n {
		stepped = stepped || c.First-n > int64(stepSlack)
		c.First = n
	}
	return stepped
}

// stepSlack is the backward clock adjustment rebase repairs without an
// audit row.
const stepSlack = time.Minute

// creditGap bounds the time a failing streak is charged between two
// attempts. Attempts follow each other at most backoff(Tries) plus about one
// tick apart; a longer gap means the wall clock stepped forward (or the
// process was stopped), and charging all of it would make the 24 h give-up
// fire early, after a single failed attempt. The excess beyond
// backoff(Tries)+MaxBackoff is not charged: First moves forward by it. A
// long stop therefore delays the give-up by at most that excess; it never
// prevents it, since every later attempt is charged its real gap.
func (c *cursor) creditGap(now time.Time) {
	if c.Next <= 0 || c.Tries <= 0 {
		return
	}
	n := now.UnixNano()
	prev := c.Next - int64(backoff(c.Tries))
	limit := int64(backoff(c.Tries) + MaxBackoff)
	if gap := n - prev; gap > limit {
		c.First = min(c.First+(gap-limit), n)
	}
}

func backoff(tries int) time.Duration {
	d := MinBackoff
	for i := 1; i < tries && d < MaxBackoff; i++ {
		d *= 2
	}
	return min(d, MaxBackoff)
}

// deliver handles the queue; moved reports that a cursor position (opened
// id or a change-feed sequence) was written past where the tick started.
func (n *Notifier) deliver(ctx context.Context, t target, cur cursor, queue []item, overflow bool, h high, now time.Time) (moved bool, err error) {
	start := cur
	movedTo := func(c cursor) bool { return c.ID != start.ID || c.FS != start.FS || c.SS != start.SS }
	sendable := 0
	for _, it := range queue {
		if !it.suppressed {
			sendable++
		}
	}
	n.mu.Lock()
	n.stat.Pending = len(queue)
	n.mu.Unlock()
	lin := n.st.Lineage()
	if overflow || sendable > n.budget(now) {
		if !n.take(now) {
			n.rateLimited(now)
			return false, nil
		}
		m, err := renderSummary(t.format, summarize(queue, overflow), now)
		if err != nil {
			return false, err
		}
		first, last := queue[0], queue[len(queue)-1]
		for _, it := range queue {
			if !it.suppressed {
				if first.suppressed {
					first = it
				}
				last = it
			}
		}
		err = n.post(ctx, t, m, deliveryID(lin, "summary", first.id(), last.id(), itoa(int64(sendable))))
		n.recordResult(err, now)
		if err != nil {
			return n.failed(ctx, cur, first, now, err, movedTo)
		}
		for _, it := range queue {
			advance(&cur, it)
		}
		advanceTo(&cur, h)
		cur.clearRetry()
		n.mu.Lock()
		n.stat.Collapsed += uint64(sendable)
		n.stat.Suppressed += uint64(len(queue) - sendable)
		n.stat.Pending = 0
		n.mu.Unlock()
		if err := n.persist(ctx, cur); err != nil {
			return false, err
		}
		return movedTo(cur), nil
	}
	dirty := false
	for i, it := range queue {
		if it.suppressed {
			advance(&cur, it)
			dirty = true
			n.mu.Lock()
			n.stat.Suppressed++
			n.mu.Unlock()
			continue
		}
		if !n.take(now) {
			// Budget was checked above; another caller (Test) used it.
			n.rateLimited(now)
			if dirty {
				if err := n.persist(ctx, cur); err != nil {
					return false, err
				}
			}
			return movedTo(cur), nil
		}
		m, err := renderIncident(t.format, it.typ.String(), it.inc, t.details, now)
		if err != nil {
			return movedTo(cur), err
		}
		err = n.post(ctx, t, m, deliveryID(lin, it.id()))
		n.recordResult(err, now)
		if err != nil {
			return n.failed(ctx, cur, it, now, err, movedTo)
		}
		advance(&cur, it)
		cur.clearRetry()
		if it.typ != evReopened {
			n.mu.Lock()
			if len(n.reported) >= maxReported {
				clear(n.reported)
			}
			n.reported[it.inc.ID] = it.inc.Severity
			n.mu.Unlock()
		}
		if err := n.persist(ctx, cur); err != nil {
			// Delivered but not recorded: kept in memory; nothing more is
			// delivered until the write succeeds (then nothing repeats; a
			// crash before that repeats it, with the same delivery id).
			return false, err
		}
		dirty = false
		n.mu.Lock()
		n.stat.Pending = len(queue) - i - 1
		n.mu.Unlock()
	}
	advanceTo(&cur, h)
	cur.clearRetry()
	if err := n.persist(ctx, cur); err != nil {
		return false, err
	}
	if len(queue) == 0 {
		n.mu.Lock()
		if n.stat.State != "ok" {
			n.stat.State, n.stat.LastError = "idle", ""
		}
		n.mu.Unlock()
	}
	return movedTo(cur), nil
}

// failed records a failed attempt for the head event: exponential backoff
// from MinBackoff to MaxBackoff, and after GiveUpAfter an audited give-up
// that moves the cursor past that one event only.
func (n *Notifier) failed(ctx context.Context, cur cursor, head item, now time.Time, cause error, movedTo func(cursor) bool) (bool, error) {
	if cur.HeadID != head.inc.ID || cur.HeadTy != uint8(head.typ) || cur.First == 0 {
		cur.HeadID, cur.HeadTy, cur.First, cur.Tries = head.inc.ID, uint8(head.typ), now.UnixNano(), 0
	} else {
		cur.creditGap(now)
	}
	cur.Tries = min(cur.Tries+1, 1_000_000)
	if now.Sub(time.Unix(0, cur.First)) >= GiveUpAfter {
		err := n.st.Audit(ctx, store.AuditEntry{Actor: "system", Action: "notify.giveup",
			Target: "incident:" + itoa(head.inc.ID), Detail: head.typ.String()})
		if err == nil {
			advance(&cur, head)
			cur.clearRetry()
			n.mu.Lock()
			n.stat.GaveUp++
			n.mu.Unlock()
			if err := n.persist(ctx, cur); err != nil {
				return false, err
			}
			return movedTo(cur), cause
		}
		// Without the audit record the event is not dropped; keep retrying.
	}
	cur.Next = now.Add(backoff(cur.Tries)).UnixNano()
	if err := n.persist(ctx, cur); err != nil {
		// The backoff is kept in memory too: no retry before cur.Next.
		return false, err
	}
	return movedTo(cur), cause
}

func summarize(queue []item, overflow bool) summaryDoc {
	s := summaryDoc{Truncated: overflow, IncidentIDs: []int64{}}
	var maxSev detect.Severity
	seen := map[int64]bool{}
	for _, it := range queue {
		if it.suppressed {
			continue
		}
		s.Events++
		switch it.typ {
		case evOpened:
			s.Opened++
		case evEscalated:
			s.Escalated++
		case evReopened:
			s.Reopened++
		}
		maxSev = max(maxSev, it.inc.Severity)
		if !seen[it.inc.ID] {
			seen[it.inc.ID] = true
			if len(s.IncidentIDs) < MaxSummaryIDs {
				s.IncidentIDs = append(s.IncidentIDs, it.inc.ID)
			} else {
				s.Truncated = true
			}
		}
	}
	s.MaxSeverity = maxSev.String()
	return s
}
