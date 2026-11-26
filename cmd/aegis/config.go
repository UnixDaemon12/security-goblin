package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/detect/rules"
	"github.com/UnixDaemon12/security-goblin/internal/kit"
	"github.com/UnixDaemon12/security-goblin/internal/store"
	"github.com/UnixDaemon12/security-goblin/internal/vault"
	"github.com/UnixDaemon12/security-goblin/internal/web"
)

// Environment variables read by "aegis serve" (docs/configuration.md is the
// user-facing table; TestConfigDocsListEveryVariable keeps them in step).
const (
	envDataDir       = "AEGIS_DATA_DIR"
	envListen        = "AEGIS_LISTEN"
	envTLSCert       = "AEGIS_TLS_CERT_FILE"
	envTLSKey        = "AEGIS_TLS_KEY_FILE"
	envSyslogUDP     = "AEGIS_SYSLOG_UDP"
	envSyslogTCP     = "AEGIS_SYSLOG_TCP"
	envSyslogTLS     = "AEGIS_SYSLOG_TLS"
	envSyslogTLSCert = "AEGIS_SYSLOG_TLS_CERT_FILE"
	envSyslogTLSKey  = "AEGIS_SYSLOG_TLS_KEY_FILE"
	envRawRetention  = "AEGIS_RAW_RETENTION"
	envLogLevel      = "AEGIS_LOG_LEVEL"
	envBackupKeep    = "AEGIS_BACKUP_KEEP"
	// Evidence policy (store.EvidencePolicy). Each one, when set, replaces
	// that part of the stored policy at start-up; unset keeps the stored
	// value (the documented default until something changes it).
	envEvidenceKeepFirst = "AEGIS_EVIDENCE_KEEP_FIRST"
	envEvidenceKeepLast  = "AEGIS_EVIDENCE_KEEP_LAST"
	envFindingCooldown   = "AEGIS_FINDING_COOLDOWN"
	envFindingMaxRows    = "AEGIS_FINDING_MAX_ROWS"
	// envEvidenceShare is the global evidence share (store.EvidenceSharePct):
	// when set, it replaces the stored share at start-up like the others.
	envEvidenceShare = "AEGIS_EVIDENCE_SHARE"
	// envAddrBurstThreshold is the auth.addr_failure_burst threshold: failed
	// sign-ins from one address within 10 minutes (rules.Options).
	envAddrBurstThreshold = "AEGIS_ADDR_BURST_THRESHOLD"
)

// knownEnv is every AEGIS_* variable the program reads. Any other AEGIS_*
// variable is refused at start-up: a typo must not silently fall back to a
// default with different security behaviour.
var knownEnv = []string{
	envDataDir, envListen, envTLSCert, envTLSKey, web.EnvAllowHTTP, web.EnvTrustedProxies,
	vault.EnvKeyFile, envSyslogUDP, envSyslogTCP, envSyslogTLS, envSyslogTLSCert, envSyslogTLSKey,
	envRawRetention, envLogLevel, envSuite, envSuiteAllowedHosts, envUILockdown, envBackupKeep,
	envEvidenceKeepFirst, envEvidenceKeepLast, envFindingCooldown, envFindingMaxRows, envEvidenceShare,
	web.EnvMaxConns, web.EnvAnonAuditMax, envAddrBurstThreshold,
}

const defaultListen = "127.0.0.1:8743"

// config is the validated serve configuration.
type config struct {
	DataDir       string
	Listen        string
	TLSCert       string
	TLSKey        string
	Web           web.Config
	KeyPath       string
	KeyCreate     bool
	SyslogUDP     string
	SyslogTCP     string
	SyslogTLS     string
	SyslogTLSCert string
	SyslogTLSKey  string
	// RawRetention is AEGIS_RAW_RETENTION (1 on, 0 off) and RawRetentionSet
	// whether it is set at all. When set it replaces the stored raw-line
	// choice at each start (applyRawEnv); unset, the stored choice
	// (Settings > Storage) is in force.
	RawRetention    bool
	RawRetentionSet bool
	LogLevel        slog.Level
	// Suite is AEGIS_SUITE=1: suite pairing is on.
	Suite bool
	// SuiteAllowed is AEGIS_SUITE_ALLOWED_HOSTS, each address normalised
	// (scheme://host:port), in the order given; nil when unset.
	SuiteAllowed []string
	// UILockdown is AEGIS_UI_LOCKDOWN=1: the pairing page only lists and
	// removes access.
	UILockdown bool
	// Evidence holds the AEGIS_EVIDENCE_* and AEGIS_FINDING_* values that
	// are set; zero fields keep the stored evidence policy.
	Evidence evidenceEnv
	// AddrBurst is AEGIS_ADDR_BURST_THRESHOLD; 0 (unset) is the rule's
	// default (rules.AddrBurstDefaultThreshold).
	AddrBurst int
}

// evidenceEnv is the part of the evidence policy set in the environment.
// A zero field is unset.
type evidenceEnv struct {
	KeepFirst, KeepLast, MaxRows int
	Cooldown                     time.Duration
	// SharePct is the global evidence share (store.EvidenceSharePct), a
	// separate store setting from the per-incident policy.
	SharePct int
}

// isSet reports whether any value is set.
func (v evidenceEnv) isSet() bool { return v.policySet() || v.SharePct != 0 }

// policySet reports whether any per-incident policy value is set.
func (v evidenceEnv) policySet() bool {
	return v.KeepFirst != 0 || v.KeepLast != 0 || v.MaxRows != 0 || v.Cooldown != 0
}

// apply returns p with the set values replaced.
func (v evidenceEnv) apply(p store.EvidencePolicy) store.EvidencePolicy {
	if v.KeepFirst != 0 {
		p.KeepFirst = v.KeepFirst
	}
	if v.KeepLast != 0 {
		p.KeepLast = v.KeepLast
	}
	if v.Cooldown != 0 {
		p.FindingCooldown = v.Cooldown
	}
	if v.MaxRows != 0 {
		p.MaxFindingRows = v.MaxRows
	}
	return p
}

// maxSuiteAllowed bounds AEGIS_SUITE_ALLOWED_HOSTS.
const maxSuiteAllowed = 32

// env is a snapshot of the process environment.
type env map[string]string

func envFrom(environ []string) env {
	e := env{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			e[k] = v
		}
	}
	return e
}

func (e env) get(k string) string { return e[k] }

// dataDir resolves AEGIS_DATA_DIR or the default; it does not create it.
func (e env) dataDir() (string, error) {
	d := e.get(envDataDir)
	if d == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", errors.New(envDataDir + " is not set and there is no user configuration directory")
		}
		d = filepath.Join(base, "security-goblin")
	}
	if strings.IndexByte(d, 0) >= 0 || !filepath.IsAbs(d) || filepath.Clean(d) != d {
		return "", errors.New(envDataDir + " must be an absolute, clean path")
	}
	return d, nil
}

// loadConfig validates the whole environment. Every problem is an error:
// the server refuses to start rather than guess.
func loadConfig(e env) (config, error) {
	var c config
	for k := range e {
		if strings.HasPrefix(k, "AEGIS_") && !slices.Contains(knownEnv, k) {
			return c, fmt.Errorf("unknown setting %s (check the spelling; see docs/configuration.md)", k)
		}
	}
	var err error
	if c.DataDir, err = e.dataDir(); err != nil {
		return c, err
	}
	c.Listen = e.get(envListen)
	if c.Listen == "" {
		c.Listen = defaultListen
	}
	if err := checkAddr(envListen, c.Listen); err != nil {
		return c, err
	}
	c.TLSCert, c.TLSKey = e.get(envTLSCert), e.get(envTLSKey)
	if err := checkPair(envTLSCert, envTLSKey, c.TLSCert, c.TLSKey); err != nil {
		return c, err
	}
	if c.Web, err = web.ConfigFromEnv(e.get, c.DataDir); err != nil {
		return c, err
	}
	if c.Web.BackupKeep, err = backupKeep(e.get(envBackupKeep)); err != nil {
		return c, err
	}
	if c.Evidence, err = evidenceFromEnv(e); err != nil {
		return c, err
	}
	if c.AddrBurst, err = addrBurstThreshold(e.get(envAddrBurstThreshold)); err != nil {
		return c, err
	}
	if c.KeyPath, c.KeyCreate, err = vault.KeyPath(e.get, c.DataDir); err != nil {
		return c, err
	}
	for _, a := range []struct{ name, val string }{{envSyslogUDP, e.get(envSyslogUDP)}, {envSyslogTCP, e.get(envSyslogTCP)}, {envSyslogTLS, e.get(envSyslogTLS)}} {
		if a.val != "" {
			if err := checkAddr(a.name, a.val); err != nil {
				return c, err
			}
		}
	}
	c.SyslogUDP, c.SyslogTCP, c.SyslogTLS = e.get(envSyslogUDP), e.get(envSyslogTCP), e.get(envSyslogTLS)
	c.SyslogTLSCert, c.SyslogTLSKey = e.get(envSyslogTLSCert), e.get(envSyslogTLSKey)
	if err := checkPair(envSyslogTLSCert, envSyslogTLSKey, c.SyslogTLSCert, c.SyslogTLSKey); err != nil {
		return c, err
	}
	if c.SyslogTLSCert == "" {
		c.SyslogTLSCert, c.SyslogTLSKey = c.TLSCert, c.TLSKey
	}
	switch {
	case c.SyslogTLS != "" && c.SyslogTLSCert == "":
		return c, errors.New(envSyslogTLS + " needs a certificate: set " + envSyslogTLSCert + "/" + envSyslogTLSKey + " or " + envTLSCert + "/" + envTLSKey)
	case c.SyslogTLS == "" && e.get(envSyslogTLSCert) != "":
		return c, errors.New(envSyslogTLSCert + " is set but " + envSyslogTLS + " is not")
	}
	switch e.get(envRawRetention) {
	case "":
	case "0":
		c.RawRetentionSet = true
	case "1":
		c.RawRetention, c.RawRetentionSet = true, true
	default:
		return c, errors.New(envRawRetention + " must be 0, 1 or unset")
	}
	switch strings.ToLower(e.get(envLogLevel)) {
	case "", "info":
		c.LogLevel = slog.LevelInfo
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "warn":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		return c, errors.New(envLogLevel + " must be debug, info, warn or error")
	}
	if c.Suite, err = onOrUnset(e, envSuite); err != nil {
		return c, err
	}
	if c.UILockdown, err = onOrUnset(e, envUILockdown); err != nil {
		return c, err
	}
	if c.SuiteAllowed, err = suiteAllowedHosts(e.get(envSuiteAllowedHosts)); err != nil {
		return c, err
	}
	if len(c.SuiteAllowed) > 0 && !c.Suite {
		return c, errors.New(envSuiteAllowedHosts + " is set but " + envSuite + " is not 1")
	}
	return c, nil
}

// backupKeep reads AEGIS_BACKUP_KEEP: how many backups the settings page's
// "Back up now" keeps. Unset or 0 means the documented default
// (web.DefaultBackupKeep, 5); otherwise a plain decimal 1..web.MaxBackupKeep.
func backupKeep(v string) (int, error) {
	if v == "" || v == "0" {
		return 0, nil
	}
	n, err := strconv.ParseUint(v, 10, 16)
	if err != nil || strconv.FormatUint(n, 10) != v || n < 1 || n > web.MaxBackupKeep {
		return 0, fmt.Errorf("%s must be a whole number from 1 to %d, or 0 or unset for the default (%d)", envBackupKeep, web.MaxBackupKeep, web.DefaultBackupKeep)
	}
	return int(n), nil
}

// addrBurstThreshold reads AEGIS_ADDR_BURST_THRESHOLD: unset is 0 (the
// rule's default), otherwise a plain whole number within the rule's bounds.
// The window, cooldown and capacity are fixed.
func addrBurstThreshold(v string) (int, error) {
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(v, 10, 16)
	if err != nil || strconv.FormatUint(n, 10) != v || n < rules.AddrBurstMinThreshold || n > rules.AddrBurstMaxThreshold {
		return 0, fmt.Errorf("%s must be a whole number from %d to %d, or unset for the default (%d)", envAddrBurstThreshold,
			rules.AddrBurstMinThreshold, rules.AddrBurstMaxThreshold, rules.AddrBurstDefaultThreshold)
	}
	return int(n), nil
}

// evidenceFromEnv reads the evidence policy variables. Each is unset (keep
// the stored value) or within the store's bounds, which are safety
// guarantees; anything else refuses to start.
func evidenceFromEnv(e env) (evidenceEnv, error) {
	var v evidenceEnv
	var err error
	if v.KeepFirst, err = boundedInt(envEvidenceKeepFirst, e.get(envEvidenceKeepFirst), store.MinEvidenceKeep, store.MaxEvidenceKeep, store.DefaultEvidencePolicy.KeepFirst); err != nil {
		return v, err
	}
	if v.KeepLast, err = boundedInt(envEvidenceKeepLast, e.get(envEvidenceKeepLast), store.MinEvidenceKeep, store.MaxEvidenceKeep, store.DefaultEvidencePolicy.KeepLast); err != nil {
		return v, err
	}
	if v.MaxRows, err = boundedInt(envFindingMaxRows, e.get(envFindingMaxRows), store.MinFindingRows, store.MaxFindingRows, store.DefaultEvidencePolicy.MaxFindingRows); err != nil {
		return v, err
	}
	if v.Cooldown, err = cooldown(envFindingCooldown, e.get(envFindingCooldown)); err != nil {
		return v, err
	}
	if v.SharePct, err = boundedInt(envEvidenceShare, e.get(envEvidenceShare), store.MinEvidenceSharePct, store.MaxEvidenceSharePct, store.DefaultEvidenceSharePct); err != nil {
		return v, err
	}
	return v, nil
}

// boundedInt reads a plain decimal lo..hi; "" is unset (0).
func boundedInt(name, s string, lo, hi, def int) (int, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || strconv.FormatUint(n, 10) != s || n < uint64(lo) || n > uint64(hi) {
		return 0, fmt.Errorf("%s must be a whole number from %d to %d, or unset to keep the stored value (default %d)", name, lo, hi, def)
	}
	return int(n), nil
}

// cooldown reads a Go duration of whole seconds within the store's
// finding cooldown bounds; "" is unset (0).
func cooldown(name, s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || len(s) > 32 || d%time.Second != 0 || d < store.MinFindingCooldown || d > store.MaxFindingCooldown {
		return 0, fmt.Errorf("%s must be a duration of whole seconds from %s to %s (for example 10m or 1h30m), or unset to keep the stored value (default %s)",
			name, store.MinFindingCooldown, store.MaxFindingCooldown, store.DefaultEvidencePolicy.FindingCooldown)
	}
	return d, nil
}

// onOrUnset reads a switch that is on only as exactly "1"; unset or empty
// is off. Anything else ("true", "yes", "0", " 1") is refused, so a switch
// that tightens security can never be silently left off.
func onOrUnset(e env, name string) (bool, error) {
	switch e.get(name) {
	case "":
		return false, nil
	case "1":
		return true, nil
	}
	return false, errors.New(name + " must be 1 or unset")
}

// suiteAllowedHosts validates AEGIS_SUITE_ALLOWED_HOSTS: a comma-separated
// list of scheme://host[:port] addresses (http or https, no path, user
// info or query), each normalised as the pairing provider compares them.
// An empty element or a duplicate is refused.
func suiteAllowedHosts(v string) ([]string, error) {
	if strings.TrimSpace(v) == "" {
		if v != "" {
			return nil, errors.New(envSuiteAllowedHosts + " is set but empty; unset it or list scheme://host[:port] addresses")
		}
		return nil, nil
	}
	parts := strings.Split(v, ",")
	if len(parts) > maxSuiteAllowed {
		return nil, fmt.Errorf("%s lists more than %d addresses", envSuiteAllowedHosts, maxSuiteAllowed)
	}
	out := make([]string, 0, len(parts))
	for i, p := range parts {
		p = strings.TrimSpace(p)
		scheme, rest, ok := strings.Cut(p, "://")
		if p == "" || !ok {
			return nil, fmt.Errorf("%s item %d must be scheme://host[:port], for example https://sg.example.com", envSuiteAllowedHosts, i+1)
		}
		n, err := kit.NormalizeAuthority(scheme, rest)
		if err != nil {
			return nil, fmt.Errorf("%s item %d must be http:// or https://, a host and an optional port, and nothing else", envSuiteAllowedHosts, i+1)
		}
		if slices.Contains(out, n) {
			return nil, fmt.Errorf("%s item %d repeats an earlier address", envSuiteAllowedHosts, i+1)
		}
		out = append(out, n)
	}
	return out, nil
}

// checkAddr accepts host:port where host is an IP literal, "localhost" or
// empty (all interfaces) and port is 0..65535. Host names are refused: the
// bound address must not depend on DNS.
func checkAddr(name, v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return fmt.Errorf("%s must be host:port, for example 127.0.0.1:8743", name)
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || strconv.FormatUint(p, 10) != port {
		return fmt.Errorf("%s has an invalid port", name)
	}
	if host == "" || host == "localhost" {
		return nil
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return fmt.Errorf("%s must use an IP address, localhost or an empty host, not a host name", name)
	}
	return nil
}

func checkPair(certName, keyName, cert, key string) error {
	if (cert == "") != (key == "") {
		return fmt.Errorf("set both %s and %s, or neither", certName, keyName)
	}
	for _, p := range []string{cert, key} {
		if p != "" && (!filepath.IsAbs(p) || strings.IndexByte(p, 0) >= 0) {
			return fmt.Errorf("%s and %s must be absolute paths", certName, keyName)
		}
	}
	return nil
}

// loopbackOnly reports whether a listen address binds loopback only.
func loopbackOnly(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}
