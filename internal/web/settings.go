package web

import (
	"context"
	"crypto/subtle"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/UnixDaemon12/security-goblin/internal/notify"
	"github.com/UnixDaemon12/security-goblin/internal/store"
)

// Settings (admins only): retention and raw-line keeping, the webhook
// (URL and signing secret sealed in the vault; the page shows only the URL's
// scheme and host, and never the secret), test webhook, backup now, and
// about.

const (
	maxRetentionDays = 3650
	maxCapGiB        = 65536
	maxWebhookURL    = 2048
	gib              = 1 << 30

	// VaultWebhookURLName is the vault name of the webhook URL. Chat
	// webhooks carry a token in the path, so the URL is a secret too.
	VaultWebhookURLName = "notify.url"
)

type settingsData struct {
	StoreKnown   bool
	EventDays    int
	ResolvedDays int
	MaxGiB       string
	RawRetain    bool   // the stored choice (raw.retain)
	RawEffective bool   // what the engine does now (Hooks.RawRetention), else the stored choice
	RawKnown     bool   // RawEffective comes from the running engine
	RawPending   bool   // the engine does not (yet) follow the stored choice
	RawEnv       string // AEGIS_RAW_RETENTION when set ("0" or "1"): it replaces the choice at each start
	Sizes        storageSizes

	WebhookURL    string // redacted: scheme and host only
	WebhookSet    bool
	WebhookPlain  bool // http, not https
	SecretSet     bool
	SecretMin     int // notify.MinSecretLen: the form's minlength
	VaultReady    bool
	CanTest       bool
	CanBackup     bool
	Backup        backupCard
	Size          sizePolicyCard
	Evidence      evidencePolicyCard
	Version       string
	SQLiteVersion string
	Lineage       string
	Epoch         uint32
	Notifier      notifierCard
}

// validWebhookURL accepts an absolute http or https URL with a host, no
// user info, no fragment, at most 2048 bytes and no spaces or hidden runes.
func validWebhookURL(v string) (*url.URL, bool) {
	if len(v) > maxWebhookURL || !utf8.ValidString(v) || strings.ContainsAny(v, " \\") {
		return nil, false
	}
	for _, r := range v {
		if isHidden(r) {
			return nil, false
		}
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil ||
		u.Fragment != "" || u.Opaque != "" || strings.HasPrefix(u.Host, ":") {
		return nil, false
	}
	return u, true
}

// redactURL shows where a webhook goes without its path or query, which
// often carry a token (chat webhooks do).
func redactURL(v string) string {
	u, ok := validWebhookURL(v)
	if !ok {
		return "(not valid)"
	}
	out := u.Scheme + "://" + u.Host
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		out += "/…"
	}
	return out
}

// parseGiB reads a size cap in GiB: 0 (no cap) up to 65536, at most two
// decimals.
func parseGiB(v string) (int64, bool) {
	if v == "" || len(v) > 12 {
		return 0, false
	}
	if i := strings.IndexByte(v, '.'); i >= 0 && len(v)-i-1 > 2 {
		return 0, false
	}
	for i := 0; i < len(v); i++ {
		if !(v[i] >= '0' && v[i] <= '9' || v[i] == '.') {
			return 0, false
		}
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || f < 0 || f > maxCapGiB {
		return 0, false
	}
	return int64(math.Round(f * gib)), true
}

func parseDays(v string) (int, bool) {
	if len(v) > 5 {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > maxRetentionDays {
		return 0, false
	}
	return n, true
}

func (s *Server) settingsView(w http.ResponseWriter, r *http.Request, c *Ctx, status int, errMsg, notice string) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	d := settingsData{SecretMin: notify.MinSecretLen, VaultReady: s.vault != nil, CanTest: s.hooks.TestWebhook != nil, CanBackup: s.hooks.BackupNow != nil,
		Backup: s.backupCard(), Version: s.about.Version, SQLiteVersion: s.about.SQLiteVersion,
		Lineage: s.st.Lineage(), Epoch: s.st.Epoch()}
	ret, err := s.st.Retention(ctx)
	raw, _, err2 := s.st.GetSetting(ctx, SettingRawRetain)
	// A URL in plain settings was saved by an earlier build; it is no longer
	// used and is removed when the webhook is saved again.
	legacy, _, err3 := s.st.GetSetting(ctx, SettingWebhookURL)
	sizes, err4 := s.storageSizes(ctx)
	if err != nil || err2 != nil || err3 != nil || err4 != nil {
		s.messageFor(w, r, c, http.StatusServiceUnavailable, "Unavailable", msgStore)
		return
	}
	d.StoreKnown = true
	d.Size = s.sizePolicyCard(ctx)
	d.Evidence = s.evidencePolicyCard(ctx)
	d.Notifier = s.notifierCard(ctx)
	d.Notifier.CSRF = c.Session.CSRF
	d.EventDays, d.ResolvedDays = ret.EventDays, ret.ResolvedDays
	d.MaxGiB = strconv.FormatFloat(float64(ret.MaxBytes)/gib, 'f', -1, 64)
	if len(d.MaxGiB) > 10 {
		d.MaxGiB = strconv.FormatFloat(float64(ret.MaxBytes)/gib, 'f', 2, 64)
	}
	d.RawRetain = raw == "1"
	d.RawEffective, d.RawEnv = d.RawRetain, s.cfg.RawRetentionEnv
	if s.hooks.RawRetention != nil {
		d.RawKnown, d.RawEffective = true, s.hooks.RawRetention()
		d.RawPending = d.RawEffective != d.RawRetain
	}
	d.Sizes = sizes
	if s.vault != nil {
		if hook, ok := s.vault.Get(VaultWebhookURLName); ok && hook != "" {
			d.WebhookSet, d.WebhookURL, d.WebhookPlain = true, redactURL(hook), strings.HasPrefix(hook, "http:")
		}
		d.SecretSet = s.vault.Has(VaultWebhookName)
	}
	if legacy != "" && !d.WebhookSet && errMsg == "" {
		errMsg = "A webhook URL saved by an earlier version is not used any more. Enter it again to seal it in the vault."
	}
	p := s.newPage(r, c, "Settings")
	p.Nav, p.Data, p.Error, p.Notice = "settings", d, errMsg, notice
	s.render(w, r, status, "settings", p)
}

var settingsNotices = map[string]string{
	"storage":       "Storage settings were saved. Retention applies on its next run.",
	"webhook":       "Webhook settings were saved.",
	"notifications": "Notification settings were saved. They apply from the notifier's next run.",
	"size":          "The size policy was saved. It applies from the next size check.",
	"floor":         "The recent-event share was saved. It applies from the next size check.",
	"evidence":      "The evidence policy was saved. It applies to findings stored from now on.",
	"backup":        "The backup started. It runs in the background; reload this page to see when it finishes.",
	"notify_reset":  "The notification position was reset. Delivery starts after everything stored now; changes recorded before the reset are not announced.",
	"unchanged":     "Nothing changed: the values sent are the ones already saved, so nothing was written or audited.",
}

// settingsUnchanged answers a settings form whose values are the ones
// already saved: nothing is written and nothing is audited, as the
// command line does for a change that is already in force.
func settingsUnchanged(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/settings?done=unchanged", http.StatusSeeOther)
}

// RetentionAuditStore saves the retention policy and plain settings with
// their audit rows in one transaction (store.SQLite). Without it the
// storage form is refused: retention never changes unaudited.
type RetentionAuditStore interface {
	SetRetentionAudited(ctx context.Context, r store.Retention, e store.AuditEntry, more ...store.AuditedSetting) error
}

// SettingAuditStore saves one plain setting with its audit row in one
// transaction (store.SQLite). The storage form uses it when only the
// raw-line choice changed; without it that change goes through
// RetentionAuditStore with the retention policy as it is.
type SettingAuditStore interface {
	PutSettingAudited(ctx context.Context, m store.AuditedSetting) error
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request, c *Ctx) {
	notice := ""
	if v := r.URL.Query()["done"]; len(v) == 1 {
		notice = settingsNotices[v[0]]
	}
	s.settingsView(w, r, c, http.StatusOK, "", notice)
}

func (s *Server) settingsStoragePost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	fail := func(status int, m string) { s.settingsView(w, r, c, status, m, "") }
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	ev, _ := single(c.Form, "event_days")
	rd, _ := single(c.Form, "resolved_days")
	mg, _ := single(c.Form, "max_gib")
	eventDays, ok1 := parseDays(strings.TrimSpace(ev))
	resolvedDays, ok2 := parseDays(strings.TrimSpace(rd))
	maxBytes, ok3 := parseGiB(strings.TrimSpace(mg))
	if !ok1 || !ok2 {
		fail(http.StatusBadRequest, "Keep events and resolved incidents from 1 to 3650 days.")
		return
	}
	if !ok3 {
		fail(http.StatusBadRequest, "The size cap is a number of GiB from 0 (no cap) to 65536, with at most two decimals.")
		return
	}
	rawV, _ := single(c.Form, "raw")
	raw := "0"
	if rawV == "1" {
		raw = "1"
	}
	rs, ok := s.st.(RetentionAuditStore)
	if !ok {
		// Fail closed: retention never changes without its audit row.
		fail(http.StatusNotImplemented, "Storage settings cannot be changed with this database.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	prevRaw, _, err := s.st.GetSetting(ctx, SettingRawRetain)
	if err != nil {
		fail(http.StatusServiceUnavailable, msgStore)
		return
	}
	// A policy that cannot be read is saved again (audited as usual).
	prevRet, err := s.st.Retention(ctx)
	ret := store.Retention{EventDays: eventDays, ResolvedDays: resolvedDays, MaxBytes: maxBytes}
	retChanged := err != nil || ret != prevRet
	rawChanged := (prevRaw == "1") != (raw == "1")
	if !retChanged && !rawChanged {
		settingsUnchanged(w, r)
		return
	}
	detail := "events=" + strconv.Itoa(eventDays) + "d,resolved=" + strconv.Itoa(resolvedDays) + "d,max_bytes=" + strconv.FormatInt(maxBytes, 10)
	action := "retention.change"
	var more []store.AuditedSetting
	if rawChanged {
		rd := "off"
		if raw == "1" {
			rd = "on"
		}
		more = append(more, store.AuditedSetting{Key: SettingRawRetain, Value: raw, Audit: s.settingAudit(c, "raw_retention.change", rd)})
	}
	release, held := s.holdActor(w, r, c, fail)
	if !held {
		return
	}
	defer release()
	var serr error
	if ps, ok := s.st.(SettingAuditStore); ok && !retChanged {
		// Only the raw-line choice changed: its own row, no retention row.
		action, detail = "raw_retention.change", more[0].Audit.Detail
		serr = ps.PutSettingAudited(ctx, more[0])
	} else {
		// The policy, the raw-line setting and their audit rows commit
		// together or not at all (R12-5).
		serr = rs.SetRetentionAudited(ctx, ret, s.settingAudit(c, "retention.change", detail), more...)
	}
	release()
	if rawChanged && !errors.Is(serr, store.ErrInvalid) {
		// The engine follows what is stored, read back (an uncertain
		// commit may or may not have changed it). A failure here is shown
		// by the page: the choice in force differs from the saved one.
		if s.hooks.RawRetentionChanged != nil {
			hctx, hcancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
			if err := s.hooks.RawRetentionChanged(hctx); err != nil {
				s.log.Warn("the raw-line choice could not be applied to the running engine")
			}
			hcancel()
		}
	}
	if serr != nil {
		if s.settingFailed(r, c, action, detail, serr) {
			fail(http.StatusServiceUnavailable, msgMaybeSaved)
			return
		}
		fail(http.StatusServiceUnavailable, "The storage settings were not saved; nothing changed. "+msgStore)
		return
	}
	http.Redirect(w, r, "/settings?done=storage", http.StatusSeeOther)
}

func (s *Server) settingsWebhookPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	fail := func(status int, m string) { s.settingsView(w, r, c, status, m, "") }
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	raw, _ := single(c.Form, "url")
	raw = strings.TrimSpace(raw)
	secret, _ := single(c.Form, "secret")
	clearSecret, _ := single(c.Form, "clear_secret")
	clearURL, _ := single(c.Form, "clear_url")
	if raw != "" && clearURL == "1" {
		fail(http.StatusBadRequest, "Either enter a new webhook URL or remove it, not both.")
		return
	}
	if raw != "" {
		if _, ok := validWebhookURL(raw); !ok {
			fail(http.StatusBadRequest, "The webhook URL must be a full http:// or https:// address with no user name, password or #fragment.")
			return
		}
	}
	if secret != "" && (len(secret) < notify.MinSecretLen || len(secret) > maxWebhookSecret) {
		// The notifier refuses a shorter secret (and then sends nothing at
		// all), so the form never seals one.
		fail(http.StatusBadRequest, msgSecretLength)
		return
	}
	if secret != "" && clearSecret == "1" {
		fail(http.StatusBadRequest, "Either set a new secret or remove it, not both.")
		return
	}
	if (raw != "" || clearURL == "1" || secret != "" || clearSecret == "1") && s.vault == nil {
		fail(http.StatusConflict, "Webhook settings need the vault, which is not available. Check the master key setting in the log.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	// A URL in plain settings was saved by an earlier build: removing it
	// is a change. Read before anything is written, so a store failure
	// changes nothing.
	legacy, _, err := s.st.GetSetting(ctx, SettingWebhookURL)
	if err != nil {
		fail(http.StatusServiceUnavailable, "The webhook settings were not saved; nothing changed. "+msgStore)
		return
	}
	// Only what differs from the vault is a change: the URL or secret
	// typed again, an empty field (keeps the saved value) or removing what
	// is not set changes nothing.
	urlDetail, secretDetail := "url_kept", "secret_kept"
	set, remove := map[string]string{}, []string{}
	if s.vault != nil {
		curURL, _ := s.vault.Get(VaultWebhookURLName)
		switch {
		case raw != "" && raw != curURL:
			set[VaultWebhookURLName], urlDetail = raw, "url_set"
		case clearURL == "1" && s.vault.Has(VaultWebhookURLName):
			remove, urlDetail = append(remove, VaultWebhookURLName), "url_cleared"
		}
		curSecret, _ := s.vault.Get(VaultWebhookName)
		switch {
		case secret != "" && subtle.ConstantTimeCompare([]byte(secret), []byte(curSecret)) != 1:
			set[VaultWebhookName], secretDetail = secret, "secret_set"
		case clearSecret == "1" && s.vault.Has(VaultWebhookName):
			remove, secretDetail = append(remove, VaultWebhookName), "secret_cleared"
		}
	}
	if len(set) == 0 && len(remove) == 0 && legacy == "" {
		settingsUnchanged(w, r)
		return
	}
	release, ok := s.holdActor(w, r, c, fail)
	if !ok {
		return
	}
	defer release()
	if len(set) > 0 || len(remove) > 0 {
		// One sealed write: the URL and the secret change together or not
		// at all.
		if err := s.vault.Apply(set, remove); err != nil {
			s.log.Error("sealing the webhook settings failed")
			fail(http.StatusServiceUnavailable, "The webhook settings could not be saved in the vault. Nothing changed in the vault.")
			return
		}
	}
	// Never keep a URL in plain settings: remove one an earlier build left.
	// The vault write above already succeeded, so a failure here is
	// reported on its own and never as if nothing was saved.
	if legacy != "" {
		err = s.st.PutSetting(ctx, SettingWebhookURL, "")
	}
	release()
	if err != nil {
		s.log.Warn("removing the old plain webhook URL failed; the vault was saved")
		s.audit(r, c.Session.User, c.Addr, "webhook.change", "webhook", urlDetail+","+secretDetail+",legacy_cleanup=fail")
		s.settingsView(w, r, c, http.StatusOK, "The webhook settings were saved in the vault, but an old copy of the URL saved by an earlier version could not be removed from the database (it is not used). Save the webhook again later to remove it.", "")
		return
	}
	s.audit(r, c.Session.User, c.Addr, "webhook.change", "webhook", urlDetail+","+secretDetail)
	http.Redirect(w, r, "/settings?done=webhook", http.StatusSeeOther)
}

func (s *Server) settingsWebhookTestPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	if s.hooks.TestWebhook == nil {
		s.settingsView(w, r, c, http.StatusNotImplemented, "Webhook tests are not available in this build.", "")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	defer cancel()
	if err := s.hooks.TestWebhook(ctx); err != nil {
		reason := webhookTestReason(err)
		s.log.Warn("webhook test failed", "reason", reason)
		s.audit(r, c.Session.User, c.Addr, "webhook.test", "webhook", "fail")
		s.settingsView(w, r, c, http.StatusBadGateway, "The test notification failed: "+reason+".", "")
		return
	}
	s.audit(r, c.Session.User, c.Addr, "webhook.test", "webhook", "ok")
	s.settingsView(w, r, c, http.StatusOK, "", "A test notification was sent.")
}

// maxWebhookSecret is the longest signing secret the form accepts.
const maxWebhookSecret = 1024

var msgSecretLength = "The signing secret must be " + strconv.Itoa(notify.MinSecretLen) + " to " +
	strconv.Itoa(maxWebhookSecret) + " characters."

// webhookTestReason names why a test notification failed, in fixed words
// only: never the URL, the secret or text from the other end. A delivery
// failure carries the notifier's fixed cause ("timeout", "HTTP status 404",
// ...); anything that does not look like one is reported generically.
func webhookTestReason(err error) string {
	switch {
	case errors.Is(err, notify.ErrDisabled):
		return "no webhook URL is set"
	case errors.Is(err, notify.ErrNoSecret):
		return "the signing secret is missing or shorter than " + strconv.Itoa(notify.MinSecretLen) + " characters"
	case errors.Is(err, notify.ErrURL):
		if cause, ok := strings.CutPrefix(err.Error(), notify.ErrURL.Error()+": "); ok && fixedCause(cause) {
			return "the webhook URL is refused (" + cause + ")"
		}
		return "the webhook URL is refused"
	case errors.Is(err, notify.ErrFormat):
		return "the notification format is unknown"
	case errors.Is(err, notify.ErrRateLimited):
		return "the notification rate limit is reached; try again in a minute"
	case errors.Is(err, notify.ErrDelivery):
		if cause, ok := strings.CutPrefix(err.Error(), notify.ErrDelivery.Error()+": "); ok && fixedCause(cause) {
			return "the webhook did not accept it (" + cause + ")"
		}
		return "the webhook did not accept it"
	}
	return "check the URL, the secret and the server log"
}

// fixedCause accepts a short cause of letters, digits and spaces only, so
// no URL, host or secret can pass through it.
func fixedCause(s string) bool {
	if s == "" || len(s) > 48 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == ' ') {
			return false
		}
	}
	return true
}
