package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/notify"
)

// Notifications on the settings page: format, details, plain HTTP for
// private hosts, and the notifier's state. The target URL and the signing
// secret stay in the Webhook card; this card reads the URL only through
// NotifierURLSource (the vault by default).

// NotifierURLSource gives the configured notification URL for checks and
// display. It is never shown in full. The default reads the vault.
type NotifierURLSource interface {
	NotifierURL(ctx context.Context) (raw string, set bool, err error)
}

// vaultURL is the default NotifierURLSource: the sealed vault entry the
// Webhook card writes (VaultWebhookURLName). Without a vault no URL is set;
// a legacy plain notify.url setting is never used.
type vaultURL struct{ s *Server }

func (u vaultURL) NotifierURL(context.Context) (string, bool, error) {
	if u.s.vault == nil {
		return "", false, nil
	}
	v, ok := u.s.vault.Get(VaultWebhookURLName)
	return v, ok && v != "", nil
}

func (s *Server) notifierURL() NotifierURLSource {
	if s.notifyURL != nil {
		return s.notifyURL
	}
	return vaultURL{s}
}

// notifierCard is the Notifications card.
type notifierCard struct {
	CSRF       string // the session's, for the card's form
	Known      bool   // the settings could be read
	Format     string
	Details    bool
	AllowHTTP  bool
	Target     string // scheme://host only
	TargetSet  bool
	URLRefused bool // the notifier refuses the URL with these settings

	StatusKnown bool
	State       string
	Healthy     bool
	LastError   string
	LastSuccess string
	LastFailure string
	NextAttempt string
	Sent        uint64
	Failed      uint64
	GaveUp      uint64
	Suppressed  uint64
	Collapsed   uint64
	Pending     int
	// Engine health as the notifier last announced it (fixed words, see
	// notifierHealth) and how many health events it delivered.
	HealthState string
	HealthOK    bool
	HealthSent  uint64
	// CanReset: the notifier reports its saved position unreadable and the
	// running service can reset it (Reset notification position).
	CanReset bool
}

func (s *Server) notifierCard(ctx context.Context) notifierCard {
	var d notifierCard
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	format, _, err1 := s.st.GetSetting(ctx, notify.SettingFormat)
	details, _, err2 := s.st.GetSetting(ctx, notify.SettingIncludeDetails)
	allow, _, err3 := s.st.GetSetting(ctx, notify.SettingAllowHTTP)
	raw, set, err4 := s.notifierURL().NotifierURL(ctx)
	if err1 == nil && err2 == nil && err3 == nil && err4 == nil {
		d.Known = true
		d.Format = string(notify.FormatJSON)
		if format == string(notify.FormatNtfy) {
			d.Format = string(notify.FormatNtfy)
		}
		d.Details, d.AllowHTTP = details == "1", allow == "1"
		if set {
			d.TargetSet, d.Target = true, redactURL(raw)
			_, err := notify.ValidateURL(raw, d.AllowHTTP)
			d.URLRefused = err != nil
		}
	}
	if s.notifierStatus != nil {
		st := s.notifierStatus()
		d.StatusKnown = true
		d.State = vocab(st.State)
		d.Healthy = st.State == "ok" || st.State == "idle"
		d.LastError = fixedText(st.LastError)
		d.LastSuccess, d.LastFailure = fmtTime(st.LastSuccess), fmtTime(st.LastFailure)
		if !st.NextAttempt.IsZero() {
			d.NextAttempt = fmtTime(st.NextAttempt)
		}
		d.Sent, d.Failed, d.GaveUp, d.Suppressed, d.Collapsed, d.Pending = st.Sent, st.Failed, st.GaveUp, st.Suppressed, st.Collapsed, st.Pending
		d.HealthState, d.HealthOK = notifierHealth(st.Health)
		d.HealthSent = st.HealthSent
		d.CanReset = st.CursorUnreadable && s.hooks.ResetNotifier != nil
	}
	return d
}

// settingsNotifierResetPost resets the notifier's unreadable delivery
// position (Notifier.ResetCursor). It needs the current password, is
// refused unless the notifier reports the position unreadable (a reset
// skips every change not yet announced), and is audited as notify.reset.
func (s *Server) settingsNotifierResetPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	fail := func(status int, m string) { s.settingsView(w, r, c, status, m, "") }
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	if s.hooks.ResetNotifier == nil || s.notifierStatus == nil || !s.notifierStatus().CursorUnreadable {
		fail(http.StatusConflict, "The notification position is readable, so there is nothing to reset.")
		return
	}
	release, held := s.holdActor(w, r, c, fail)
	if !held {
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	addr := ""
	if c.Addr.IsValid() {
		addr = c.Addr.String()
	}
	err := s.hooks.ResetNotifier(notify.WithActorAddr(ctx, addr), c.Session.User)
	release()
	if err != nil {
		s.log.Error("resetting the notification position failed")
		s.audit(r, c.Session.User, c.Addr, "notify.reset", "notify.cursor", "fail")
		fail(http.StatusServiceUnavailable, "The notification position could not be reset. Nothing was changed, or the change may not have been saved; see the server log and try again.")
		return
	}
	http.Redirect(w, r, "/settings?done=notify_reset", http.StatusSeeOther)
}

// notifierHealthCodes are the reason codes a health state may carry
// (notify.Health*). Anything else is shown as "unknown".
var notifierHealthCodes = map[string]bool{
	notify.HealthStorageFull: true, notify.HealthStorageFullEvidence: true, notify.HealthStorageFullNoRoom: true, notify.HealthCommitUncertain: true,
	notify.HealthBatchRejected: true, notify.HealthStorageError: true, notify.HealthClock: true,
	notify.HealthBackpressure: true, notify.HealthIntegrity: true, notify.HealthRuleCapacity: true,
	notify.HealthClockStep: true, notify.HealthRuleFailure: true, notify.HealthOther: true,
	notify.HealthStorageFullRecent: true,
}

// notifierHealth turns notify.Status.Health ("ok", "full:<code>" or
// "degraded:<code>") into display text from a fixed vocabulary: "ok",
// "full (<code>)", "degraded (<code>)", or "unknown" for anything else.
func notifierHealth(h string) (string, bool) {
	if h == "ok" {
		return "ok", true
	}
	state, code, ok := strings.Cut(h, ":")
	if !ok || (state != "full" && state != "degraded") || !notifierHealthCodes[code] {
		return "unknown", false
	}
	return state + " (" + code + ")", false
}

// fixedText keeps a fixed-vocabulary message displayable: printable ASCII
// of at most 160 bytes; anything else is "unknown".
func fixedText(v string) string {
	if len(v) > 160 {
		return "unknown"
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return "unknown"
		}
	}
	return v
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// settingsNotifierPost saves format, include details and plain HTTP for
// private hosts. It needs the current password and is audited.
func (s *Server) settingsNotifierPost(w http.ResponseWriter, r *http.Request, c *Ctx) {
	fail := func(status int, m string) { s.settingsView(w, r, c, status, m, "") }
	if !s.reauthAnswered(w, r, s.reauth(r, c), fail) {
		return
	}
	format, ok1 := single(c.Form, "format")
	details, _ := single(c.Form, "include_details")
	allow, _ := single(c.Form, "allow_http")
	if !ok1 || (format != string(notify.FormatJSON) && format != string(notify.FormatNtfy)) ||
		len(c.Form["include_details"]) > 1 || len(c.Form["allow_http"]) > 1 {
		fail(http.StatusBadRequest, "Choose the JSON or ntfy format.")
		return
	}
	want := map[string]string{notify.SettingFormat: format, notify.SettingIncludeDetails: "0", notify.SettingAllowHTTP: "0"}
	if details == "1" {
		want[notify.SettingIncludeDetails] = "1"
	}
	if allow == "1" {
		want[notify.SettingAllowHTTP] = "1"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	keys := []string{notify.SettingFormat, notify.SettingIncludeDetails, notify.SettingAllowHTTP}
	prev := map[string]string{}
	for _, k := range keys {
		v, _, err := s.st.GetSetting(ctx, k)
		if err != nil {
			fail(http.StatusServiceUnavailable, msgStore)
			return
		}
		switch {
		case k == notify.SettingFormat && v == "":
			v = string(notify.FormatJSON) // the notifier's default
		case k != notify.SettingFormat && v != "1":
			v = "0" // anything but "1" is off for the notifier
		}
		prev[k] = v
	}
	release, held := s.holdActor(w, r, c, fail)
	if !held {
		return
	}
	defer release()
	var changed []string
	for _, k := range keys {
		if prev[k] == want[k] {
			continue
		}
		if err := s.st.PutSetting(ctx, k, want[k]); err != nil {
			release()
			if len(changed) > 0 {
				s.audit(r, c.Session.User, c.Addr, "notify.settings", "notifications", strings.Join(changed, ","))
			}
			fail(http.StatusServiceUnavailable, msgStore)
			return
		}
		changed = append(changed, notifierSettingName(k)+"="+notifierSettingValue(k, want[k]))
	}
	release()
	if len(changed) > 0 {
		s.audit(r, c.Session.User, c.Addr, "notify.settings", "notifications", strings.Join(changed, ","))
	}
	http.Redirect(w, r, "/settings?done=notifications", http.StatusSeeOther)
}

func notifierSettingName(k string) string {
	switch k {
	case notify.SettingIncludeDetails:
		return "details"
	case notify.SettingAllowHTTP:
		return "allow_http"
	}
	return "format"
}

func notifierSettingValue(k, v string) string {
	if k == notify.SettingFormat {
		return v
	}
	return onOff(v == "1")
}
