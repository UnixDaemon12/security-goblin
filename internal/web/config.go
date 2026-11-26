package web

import (
	"errors"
	"strconv"

	"github.com/UnixDaemon12/security-goblin/internal/auth"
)

// Environment names the web layer reads.
const (
	EnvAllowHTTP      = "AEGIS_ALLOW_HTTP"      // "1" allows sessions over plain HTTP from any address
	EnvTrustedProxies = "AEGIS_TRUSTED_PROXIES" // comma-separated addresses or CIDR prefixes
	// EnvRawRetention is read here only so the settings page can say that
	// it is set and replaces the stored raw-line choice at each start
	// (cmd/aegis validates it and applies it, audited).
	EnvRawRetention = "AEGIS_RAW_RETENTION"
	// EnvAnonAuditMax is how many audit rows clients that have not signed
	// in may cause per 15 minutes, across all addresses (Config.
	// AnonAuditPerWindow): a whole number from 1 to 1024, unset for the
	// default (32). That a budget exists is not configurable.
	EnvAnonAuditMax = "AEGIS_ANON_AUDIT_MAX"
)

// ConfigFromEnv fills the transport fields of a Config from the environment.
// AEGIS_ALLOW_HTTP must be exactly "1" or empty; anything else is an error
// (a typo must not silently change security behaviour).
func ConfigFromEnv(getenv func(string) string, dataDir string) (Config, error) {
	cfg := Config{DataDir: dataDir}
	switch getenv(EnvAllowHTTP) {
	case "":
	case "1":
		cfg.AllowHTTP = true
	default:
		return Config{}, errors.New(EnvAllowHTTP + " must be 1 or unset")
	}
	p, err := ParseTrustedProxies(getenv(EnvTrustedProxies))
	if err != nil {
		return Config{}, errors.New(EnvTrustedProxies + ": " + err.Error())
	}
	cfg.TrustedProxies = p
	switch v := getenv(EnvRawRetention); v {
	case "":
	case "0", "1":
		cfg.RawRetentionEnv = v
	default:
		return Config{}, errors.New(EnvRawRetention + " must be 0, 1 or unset")
	}
	if cfg.MaxConns, err = parseMaxConns(getenv(EnvMaxConns)); err != nil {
		return Config{}, err
	}
	if cfg.AnonAuditPerWindow, err = parseAnonAuditMax(getenv(EnvAnonAuditMax)); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// parseAnonAuditMax reads AEGIS_ANON_AUDIT_MAX: unset is 0 (the default,
// auth.DefaultAuditPerWindow), otherwise a plain whole number from
// auth.MinAuditPerWindow to auth.MaxAuditPerWindow.
func parseAnonAuditMax(v string) (int, error) {
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || strconv.Itoa(n) != v || n < auth.MinAuditPerWindow || n > auth.MaxAuditPerWindow {
		return 0, errors.New(EnvAnonAuditMax + " must be a whole number from " + strconv.Itoa(auth.MinAuditPerWindow) + " to " +
			strconv.Itoa(auth.MaxAuditPerWindow) + ", or unset for the default (" + strconv.Itoa(auth.DefaultAuditPerWindow) + ")")
	}
	return n, nil
}
