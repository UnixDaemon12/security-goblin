package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/engine"
	"github.com/UnixDaemon12/security-goblin/internal/intake"
	"github.com/UnixDaemon12/security-goblin/internal/notify"
	"github.com/UnixDaemon12/security-goblin/internal/parse/all"
	"github.com/UnixDaemon12/security-goblin/internal/store"
	"github.com/UnixDaemon12/security-goblin/internal/suite"
	"github.com/UnixDaemon12/security-goblin/internal/vault"
	"github.com/UnixDaemon12/security-goblin/internal/web"
)

// Timings of the serve command. Variables so tests can shorten them.
var (
	retentionEvery   = time.Hour
	retentionFirst   = 5 * time.Minute
	retentionTimeout = 15 * time.Minute
	startTimeout     = 10 * time.Minute // store open + engine warm-up
	shutdownTimeout  = 30 * time.Second
	reloadTimeout    = 30 * time.Second
	// httpShutdownTimeout bounds how long shutdown waits for in-flight web
	// requests (a slow upload, a stuck client) before closing them.
	httpShutdownTimeout = 10 * time.Second
	// engineStopReserve is the least time the engine always gets to flush
	// its queue and save rule state at shutdown, however long the steps
	// before it took. shutdownTimeout plus this is the worst case, which
	// is why compose.yaml sets stop_grace_period: 40s.
	engineStopReserve = 10 * time.Second
)

// ingestBodyLimit is the router's body cap for the ingest mount: one byte
// over intake's own limit, so intake (not the router) answers 413.
const ingestBodyLimit = intake.DefaultHTTPMaxBody + 1

var errStopping = errors.New("the server is shutting down")

// server is one running "aegis serve" instance.
type server struct {
	cfg config
	log *slog.Logger

	st     *store.SQLite
	eng    *engine.Engine
	vault  *vault.Store
	vkey   vault.Key // checks the sealed settings copy of a UI backup
	routes *intake.Routes
	common intake.Common
	web    *web.Server
	http   *http.Server
	cert   *web.CertReloader // nil without TLS

	notifier *notify.Notifier
	suite    *suite.Service // nil when pairing is off

	httpLn net.Listener
	udp    *intake.UDPListener
	tcp    *intake.TCPListener
	tls    *intake.TCPListener

	ctx    context.Context // listeners and timers; cancelled at shutdown
	cancel context.CancelFunc
	wg     sync.WaitGroup // listener, timer and HTTP goroutines
	failed chan error     // a component stopped on its own (buffered, first error wins)

	reloadMu sync.Mutex // serializes reloads and tailer changes
	stopping bool       // guarded by reloadMu
	tailers  map[string]*tailer
	twg      sync.WaitGroup // tailer goroutines

	shutOnce sync.Once
	shutErr  error
}

type tailer struct {
	path   string
	cancel context.CancelFunc
	done   chan struct{}
}

// newLogger returns the structured logger used by serve. Log records hold
// ids, counts and fixed messages only: no secrets and no log lines.
func newLogger(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
}

var memLimitOnce sync.Once

// Where the process's own cgroup is named and where cgroup v2 is mounted.
const (
	procSelfCgroup = "/proc/self/cgroup"
	cgroupV2Root   = "/sys/fs/cgroup"
)

// Bounds on reading /proc/self/cgroup: its size, the length of the cgroup
// path and how many levels are walked up from it.
const (
	maxProcCgroupBytes = 64 << 10
	maxCgroupPathLen   = 4096
	maxCgroupDepth     = 64
)

// setMemoryLimit gives the Go runtime a soft memory limit of
// engine.MemoryLimitPercent of the cgroup memory limit (cgroupMemoryLimit:
// the container's, or the systemd service's own MemoryMax=), so the
// garbage collector works harder before the kernel's OOM killer acts. It
// does nothing when GOMEMLIMIT is set (the operator's choice wins) or the
// limit is unreadable or unlimited. It runs and logs once per process.
func setMemoryLimit(log *slog.Logger) {
	memLimitOnce.Do(func() {
		if _, set := os.LookupEnv("GOMEMLIMIT"); set {
			log.Info("go memory limit from GOMEMLIMIT", "bytes", debug.SetMemoryLimit(-1))
			return
		}
		cg, from, ok := cgroupMemoryLimit(os.ReadFile, procSelfCgroup, cgroupV2Root)
		if !ok {
			return
		}
		lim := engine.GoMemoryLimit(cg)
		debug.SetMemoryLimit(lim)
		log.Info("go memory limit set from the container limit", "bytes", lim, "container_bytes", cg, "cgroup", from)
	})
}

// cgroupMemoryLimit is the smallest memory limit that applies to this
// process: the cgroup root's (engine.CgroupMemoryLimit, which is the
// container's own cgroup inside a cgroup namespace) and, on cgroup v2, the
// memory.max of the process's own cgroup and each ancestor below the root
// (serviceCgroupLimit). The second is how a systemd unit's MemoryMax=
// reaches the process: a service has no cgroup namespace, and the root
// cgroup has no memory.max. from is "container" or "service".
func cgroupMemoryLimit(read func(string) ([]byte, error), procCgroup, root string) (limit int64, from string, ok bool) {
	limit, ok = engine.CgroupMemoryLimit(read)
	if ok {
		from = "container"
	}
	if svc, sok := serviceCgroupLimit(read, procCgroup, root); sok && (!ok || svc < limit) {
		limit, from, ok = svc, "service", true
	}
	return limit, from, ok
}

// serviceCgroupLimit reads the cgroup v2 path of this process from
// procCgroup (the "0::<path>" line) and returns the smallest memory.max
// under root along that path, from the process's own cgroup up to (not
// including) the root. ok is false when the file has no v2 line, the path
// is the root or not a clean absolute path, or no level sets a limit.
// Reads, path length and depth are bounded.
func serviceCgroupLimit(read func(string) ([]byte, error), procCgroup, root string) (int64, bool) {
	b, err := read(procCgroup)
	if err != nil || len(b) > maxProcCgroupBytes {
		return 0, false
	}
	path := ""
	for _, line := range strings.Split(string(b), "\n") {
		if p, found := strings.CutPrefix(line, "0::"); found {
			path = p
			break
		}
	}
	if path == "" || path == "/" || len(path) > maxCgroupPathLen || !strings.HasPrefix(path, "/") ||
		strings.IndexByte(path, 0) >= 0 || filepath.Clean(path) != path {
		return 0, false
	}
	var best int64
	for depth := 0; path != "/" && depth < maxCgroupDepth; depth++ {
		if n, ok := cgroupLimitValue(read, root+path+"/memory.max"); ok && (best == 0 || n < best) {
			best = n
		}
		path = filepath.Dir(path)
	}
	return best, best > 0
}

// cgroupLimitValue reads one cgroup v2 memory.max file: a positive byte
// count, or "max" (no limit, ok false).
func cgroupLimitValue(read func(string) ([]byte, error), file string) (int64, bool) {
	b, err := read(file)
	if err != nil || len(b) > 64 {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n <= 0 || n >= 1<<62 {
		return 0, false
	}
	return n, true
}

// startServer brings every component up in order: data directory, vault
// key, store, engine (warm-up), intake listeners and file tailers, web
// server, retention timer. On any failure what was started is stopped again
// and the error is returned.
func startServer(ctx context.Context, cfg config, log *slog.Logger) (_ *server, err error) {
	s := &server{cfg: cfg, log: log, routes: &intake.Routes{}, tailers: map[string]*tailer{}, failed: make(chan error, 1)}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer func() {
		if err != nil {
			sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			_ = s.shutdown(sctx)
			cancel()
		}
	}()
	sctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	setMemoryLimit(log)

	// 1. Data directory.
	if err := ensureDataDir(cfg.DataDir); err != nil {
		return nil, err
	}
	// 2. Vault key (outside the data directory) and sealed settings.
	key, created, err := vault.LoadKey(cfg.KeyPath, cfg.KeyCreate)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	if created {
		log.Info("created a new master key; back it up separately from the data directory", "key_id", key.ID())
	}
	s.vkey = key
	if s.vault, err = vault.Open(vault.Path(cfg.DataDir), key); err != nil {
		return nil, fmt.Errorf("sealed settings: %w", err)
	}
	// 3. Store (Open runs quick_check and the schema check).
	if s.st, err = store.Open(sctx, cfg.DataDir); err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	log.Info("database open", "epoch", s.st.Epoch(), "lineage", s.st.Lineage(), "sqlite", s.st.SQLiteVersion())
	if err := applyEvidenceEnv(sctx, s.st, cfg.Evidence, log); err != nil {
		return nil, err
	}
	keepRaw, err := applyRawEnv(sctx, s.st, cfg, log)
	if err != nil {
		return nil, err
	}
	// 4. Engine, with warm-up.
	// PrivilegedNames is left empty: the rule's built-in names (root, admin,
	// administrator, root@pam) apply.
	if s.eng, err = engine.New(engine.Config{Store: s.st, Parsers: all.Default(), RetainRaw: keepRaw,
		PersistState: true, AddrBurstThreshold: cfg.AddrBurst, Logger: log.With("component", "engine")}); err != nil {
		return nil, err
	}
	if err := s.eng.Start(sctx); err != nil {
		s.eng = nil // a failed Start leaves nothing to stop
		return nil, fmt.Errorf("engine: %w", err)
	}
	// 5. Intake: routes, listeners for configured addresses, file tailers.
	srcs, err := s.st.ListSources(sctx)
	if err != nil {
		return nil, fmt.Errorf("sources: %w", err)
	}
	s.routes.Store(intake.NewTable(srcs))
	s.common = intake.Common{Routes: s.routes, Sink: s.eng, Counter: s.eng.Counter(), Epoch: s.st.Epoch(), Seq: new(intake.Sequencer)}
	if err := s.startListeners(); err != nil {
		return nil, err
	}
	s.logIntake()
	s.reloadMu.Lock()
	s.syncTailers(srcs)
	s.reloadMu.Unlock()
	s.warnUnserved(srcs)
	// 6. Web server, with HTTP ingest mounted.
	ingest, err := intake.NewHTTPIngest(intake.HTTPIngestConfig{Common: s.common})
	if err != nil {
		return nil, err
	}
	if cfg.TLSCert != "" {
		if s.cert, err = web.NewCertReloader(cfg.TLSCert, cfg.TLSKey, s.log); err != nil {
			return nil, fmt.Errorf("web TLS certificate: %w", err)
		}
	}
	if err := s.startNotifier(); err != nil {
		return nil, err
	}
	s.startSuite(s.cert, cfg.Web.TrustedProxies)
	if s.web, err = web.New(cfg.Web, web.Deps{Store: s.st, Vault: s.vault, Logger: log.With("component", "web"),
		Mounts: web.ProductionMounts(ingest, ingestBodyLimit),
		Status: statusAdapter{s.eng},
		Hooks: web.Hooks{SourcesChanged: s.reload, TestWebhook: s.notifier.Test, BackupNow: s.backupNow,
			RawRetentionChanged: s.rawRetentionChanged, RawRetention: s.eng.RetainRaw,
			BackupRecord: func() (store.BackupRecord, bool) {
				r, ok, err := store.ReadBackupRecord(s.cfg.DataDir)
				return r, ok && err == nil
			},
			ResetNotifier: s.notifier.ResetCursor},
		About: web.About{Version: version, SQLiteVersion: s.st.SQLiteVersion()},
		Pairing: web.PairingDeps{Service: s.suite, Lockdown: cfg.UILockdown,
			OffReason: web.PairingOffReason(cfg.Suite, s.suite != nil)},
		NotifierStatus: s.notifier.Status,
		Listeners:      web.Listeners{Known: true, UDP: cfg.SyslogUDP != "", TCP: cfg.SyslogTCP != "", TLS: cfg.SyslogTLS != ""},
	}); err != nil {
		return nil, err
	}
	if err := s.startWeb(); err != nil {
		return nil, err
	}
	// 7. Timers.
	s.wg.Add(2)
	go func() { defer s.wg.Done(); s.web.Maintain(s.ctx) }()
	go func() { defer s.wg.Done(); s.retentionLoop() }()
	s.web.PublishSetupCode()
	log.Info("security goblin is serving", "listen", s.httpLn.Addr().String(), "tls", cfg.TLSCert != "")
	return s, nil
}

// applyEvidenceEnv applies the AEGIS_EVIDENCE_*, AEGIS_FINDING_* and
// AEGIS_EVIDENCE_SHARE values that are set to the stored evidence policy
// and share before the engine starts. A real change is saved with its
// audit row in one transaction (evidence_policy.change, via=env; see
// auditedChange); when the
// stored values already match nothing is written. A failure, including an
// audit failure, refuses the start.
func applyEvidenceEnv(ctx context.Context, st *store.SQLite, v evidenceEnv, log *slog.Logger) error {
	if !v.isSet() {
		return nil
	}
	changed, err := applyEvidenceChange(ctx, st, v, "env")
	if err != nil {
		return fmt.Errorf("from the environment: %w", err)
	}
	if changed {
		p, _ := st.EvidencePolicy(ctx)
		share, _ := st.EvidenceSharePct(ctx)
		log.Info("evidence policy changed from the environment", "keep_first", p.KeepFirst, "keep_last", p.KeepLast,
			"finding_cooldown_s", int64(p.FindingCooldown/time.Second), "max_finding_rows", p.MaxFindingRows, "evidence_share_pct", share)
	}
	return nil
}

// auditRawRetentionChange is the audit action of a raw-line retention
// change, from the settings page (detail on/off) and from
// AEGIS_RAW_RETENTION at start-up (detail on,via=env / off,via=env).
const auditRawRetentionChange = "raw_retention.change"

// rawSettingStore is what raw-line retention needs from the store.
type rawSettingStore interface {
	auditWriter
	GetSetting(ctx context.Context, key string) (string, bool, error)
	PutSettingAudited(ctx context.Context, m store.AuditedSetting) error
}

// storedRaw reads the stored raw-line choice (web.SettingRawRetain): "1"
// keeps raw lines, anything else (or no value) does not.
func storedRaw(ctx context.Context, st rawSettingStore) (bool, error) {
	v, _, err := st.GetSetting(ctx, web.SettingRawRetain)
	return v == "1", err
}

// applyRawEnv returns the raw-line choice the engine starts with: the
// stored choice (Settings > Storage), replaced first by
// AEGIS_RAW_RETENTION when that is set. A real change is saved with its
// audit row in one transaction (raw_retention.change, via=env; see
// auditedChange); when the stored choice already matches nothing is
// written. A failure, including an audit failure, refuses the start: the
// server never runs with a choice it could not record.
func applyRawEnv(ctx context.Context, st rawSettingStore, cfg config, log *slog.Logger) (bool, error) {
	cur, err := storedRaw(ctx, st)
	if err != nil {
		return false, fmt.Errorf("raw-line setting: %w", err)
	}
	if !cfg.RawRetentionSet || cur == cfg.RawRetention {
		return cur, nil
	}
	val, detail := "0", "off,via=env"
	if cfg.RawRetention {
		val, detail = "1", "on,via=env"
	}
	if err := auditedChange(ctx, st, auditRawRetentionChange, detail, "Settings > Storage", func(e store.AuditEntry) error {
		return st.PutSettingAudited(ctx, store.AuditedSetting{Key: web.SettingRawRetain, Value: val, Audit: e})
	}); err != nil {
		return false, fmt.Errorf("%s from the environment: %w", envRawRetention, err)
	}
	log.Info("raw-line retention changed from the environment", "keep_raw", cfg.RawRetention)
	return cfg.RawRetention, nil
}

// rawRetentionChanged is web.Hooks.RawRetentionChanged: it applies the
// stored raw-line choice to the running engine, from the next record it
// parses. It reads the stored value rather than trusting the form, so
// after a commit with an unknown outcome the engine follows what the
// database holds.
func (s *server) rawRetentionChanged(ctx context.Context) error {
	on, err := storedRaw(ctx, s.st)
	if err != nil {
		return err
	}
	if s.eng.RetainRaw() != on {
		s.eng.SetRetainRaw(on)
		s.log.Info("raw-line retention changed from the settings page", "keep_raw", on)
	}
	return nil
}

// ensureDataDir creates the data directory (mode 0700) when missing. An
// existing path must be a real directory; store.Open checks its owner and
// mode.
func ensureDataDir(dir string) error {
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("cannot create the data directory %s", dir)
		}
		return os.Chmod(dir, 0o700)
	case err != nil:
		return fmt.Errorf("cannot read the data directory %s", dir)
	case fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir():
		return fmt.Errorf("the data directory %s is not a plain directory", dir)
	}
	return nil
}

func (s *server) fail(component string, err error) {
	if err == nil || s.ctx.Err() != nil {
		return
	}
	s.log.Error("a component stopped unexpectedly; shutting down", "component", component)
	select {
	case s.failed <- fmt.Errorf("%s stopped: %w", component, err):
	default:
	}
}

func (s *server) startListeners() error {
	var err error
	if s.cfg.SyslogUDP != "" {
		if s.udp, err = intake.NewUDPListener(intake.UDPConfig{Common: s.common, Addr: s.cfg.SyslogUDP, ReadBuffer: 4 << 20}); err != nil {
			return fmt.Errorf("syslog UDP listener: %w", err)
		}
		s.log.Warn("syslog UDP is an unauthenticated transport: anyone who can reach it can forge messages from an allowed address", "listen", s.udp.Addr().String())
		s.run("syslog-udp", s.udp.Run)
	}
	if s.cfg.SyslogTCP != "" {
		if s.tcp, err = intake.NewTCPListener(intake.TCPConfig{Common: s.common, Addr: s.cfg.SyslogTCP}); err != nil {
			return fmt.Errorf("syslog TCP listener: %w", err)
		}
		s.log.Info("syslog TCP listening", "listen", s.tcp.Addr().String())
		s.run("syslog-tcp", s.tcp.Run)
	}
	if s.cfg.SyslogTLS != "" {
		cr, err := web.NewCertReloader(s.cfg.SyslogTLSCert, s.cfg.SyslogTLSKey, s.log)
		if err != nil {
			return fmt.Errorf("syslog TLS certificate: %w", err)
		}
		tc := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cr.GetCertificate}
		if s.tls, err = intake.NewTCPListener(intake.TCPConfig{Common: s.common, Addr: s.cfg.SyslogTLS, TLS: tc}); err != nil {
			return fmt.Errorf("syslog TLS listener: %w", err)
		}
		s.log.Info("syslog TLS listening", "listen", s.tls.Addr().String())
		s.run("syslog-tls", s.tls.Run)
	}
	return nil
}

// logIntake logs which syslog intake listeners run, at start-up, and
// warns when none does: then only HTTP ingest and file sources can receive
// anything, and syslog sources stay "never seen". Senders are still
// accepted only from the allowed addresses of an enabled source.
func (s *server) logIntake() {
	addr := func(set bool, a func() net.Addr) string {
		if !set {
			return "off"
		}
		return a().String()
	}
	udp := addr(s.udp != nil, func() net.Addr { return s.udp.Addr() })
	tcp := addr(s.tcp != nil, func() net.Addr { return s.tcp.Addr() })
	tlsAddr := addr(s.tls != nil, func() net.Addr { return s.tls.Addr() })
	s.log.Info("intake listeners", "syslog_udp", udp, "syslog_tcp", tcp, "syslog_tls", tlsAddr, "http_ingest", "web listener")
	if s.udp == nil && s.tcp == nil && s.tls == nil {
		s.log.Warn("no syslog listener is running: syslog sources cannot receive anything; set " +
			envSyslogUDP + ", " + envSyslogTCP + " or " + envSyslogTLS + " (HTTP ingest and file sources still work)")
	}
}

func (s *server) run(name string, f func(context.Context) error) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.fail(name, f(s.ctx))
	}()
}

func (s *server) startWeb() error {
	var tc *tls.Config
	if s.cert != nil {
		tc = web.TLSConfig(s.cert)
	} else if !loopbackOnly(s.cfg.Listen) {
		if s.cfg.Web.AllowHTTP {
			s.log.Warn("plain HTTP on a network address with " + web.EnvAllowHTTP + "=1: passwords and session cookies cross the network in clear text")
		} else if len(s.cfg.Web.TrustedProxies) == 0 {
			s.log.Warn("plain HTTP on a network address without a trusted HTTPS proxy: sign-in is refused except from this machine")
		}
	}
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("web listener: %w", err)
	}
	// The connection cap (AEGIS_MAX_CONNS) sits under TLS, so a refused
	// connection costs no handshake; suite paths share the same listener.
	ln = s.web.LimitListener(ln)
	s.httpLn = ln
	// The suite guard sees the raw target before the web router (pairing
	// spec 4.1); with pairing off it answers suite paths as unknown.
	s.http = web.NewHTTPServer(ln.Addr().String(), s.suite.Wrap(s.web.Handler()), tc, s.log.With("component", "http"))
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		var err error
		if tc != nil {
			err = s.http.ServeTLS(ln, "", "")
		} else {
			err = s.http.Serve(ln)
		}
		if !errors.Is(err, http.ErrServerClosed) {
			s.fail("web", err)
		}
	}()
	return nil
}

func (s *server) retentionLoop() {
	t := time.NewTimer(retentionFirst)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(s.ctx, retentionTimeout)
		res, err := s.st.ApplyRetention(ctx, time.Now())
		cancel()
		if err != nil {
			if s.ctx.Err() == nil {
				s.log.Warn("retention run failed; it is retried next hour", "class", errClass(err))
			}
		} else {
			s.log.Info("retention applied", "events_deleted", res.EventsDeleted, "incidents_deleted", res.IncidentsDeleted, "bytes", res.BytesAfter,
				"size_events_deleted", res.SizeEventsDeleted, "size_outcome", string(res.SizeOutcome))
		}
		t.Reset(retentionEvery)
	}
}

// reload is web.Deps.SourcesChanged: it re-reads sources and updates the
// engine's parser chains, the intake routes and the file tailers.
func (s *server) reload(ctx context.Context) error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	if s.stopping {
		return errStopping
	}
	ctx, cancel := context.WithTimeout(ctx, reloadTimeout)
	defer cancel()
	srcs, err := s.st.ListSources(ctx)
	if err != nil {
		return err
	}
	// Parsers first, so a new source's first record finds its chain.
	if err := s.eng.Reload(ctx); err != nil {
		return err
	}
	s.routes.Store(intake.NewTable(srcs))
	s.syncTailers(srcs)
	s.warnUnserved(srcs)
	s.log.Info("sources reloaded", "sources", len(srcs), "file_tailers", len(s.tailers))
	return nil
}

// syncTailers starts, stops or restarts file tailers to match srcs. The
// caller holds reloadMu.
func (s *server) syncTailers(srcs []store.Source) {
	want := map[string]string{}
	for _, src := range srcs {
		if src.Enabled && src.Type == store.SourceFile && src.FilePath != "" {
			want[src.ID] = src.FilePath
		}
	}
	for id, t := range s.tailers {
		if p, ok := want[id]; !ok || p != t.path {
			t.cancel()
			<-t.done
			delete(s.tailers, id)
		}
	}
	if s.stopping {
		return
	}
	tlog := s.log.With("component", "tail")
	offsets := store.NewFileOffsets(s.st, tlog)
	queue := intake.NewSettingsQueue(s.st, tlog)
	onLost := func(source, reason string) {
		tlog.Warn("a tailed file's unread lines were counted dropped", "source", source, "reason", reason)
	}
	for id, path := range want {
		if _, ok := s.tailers[id]; ok {
			continue
		}
		if why := fileSourceRefusal(path, []string{s.cfg.DataDir}, []string{s.cfg.KeyPath}); why != "" {
			s.log.Error("refusing to tail a file source", "source", id, "reason", why)
			continue
		}
		ft, err := intake.NewFileTailer(intake.FileConfig{Common: s.common, Source: id, Path: path, Offsets: offsets, Queue: queue, OnLost: onLost, StartAtEnd: true})
		if err != nil {
			s.log.Error("cannot tail a file source", "source", id)
			continue
		}
		ctx, cancel := context.WithCancel(s.ctx)
		t := &tailer{path: path, cancel: cancel, done: make(chan struct{})}
		s.tailers[id] = t
		s.twg.Add(1)
		go func() {
			defer s.twg.Done()
			defer close(t.done)
			if err := ft.Run(ctx); err != nil {
				s.log.Error("file tailer stopped", "source", id)
			}
		}()
	}
}

// warnUnserved logs enabled sources whose transport has no listener, so a
// source that can never receive anything is visible at once.
func (s *server) warnUnserved(srcs []store.Source) {
	for _, src := range srcs {
		if !src.Enabled {
			continue
		}
		missing := false
		switch src.Type {
		case store.SourceSyslogUDP:
			missing = s.cfg.SyslogUDP == ""
		case store.SourceSyslogTCP:
			missing = s.cfg.SyslogTCP == ""
		case store.SourceSyslogTLS:
			missing = s.cfg.SyslogTLS == ""
		}
		if missing {
			s.log.Warn("a source's transport has no listener; it cannot receive anything", "source", src.ID, "type", string(src.Type))
		}
	}
}

// shutdown stops everything in reverse start order within ctx's deadline:
// web (no new ingest), listeners and timers, the web server's background
// backup, file tailers (saving their positions), engine (flushing its
// queue), store.
func (s *server) shutdown(ctx context.Context) error {
	s.shutOnce.Do(func() { s.shutErr = s.doShutdown(ctx) })
	return s.shutErr
}

func (s *server) doShutdown(ctx context.Context) error {
	var errs []error
	if s.http != nil {
		hctx, hcancel := context.WithTimeout(ctx, httpShutdownTimeout)
		err := s.http.Shutdown(hctx)
		hcancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("web: %w", err))
			_ = s.http.Close()
		}
	} else if s.httpLn != nil {
		_ = s.httpLn.Close()
	}
	s.cancel() // listeners close their sockets and connections; timers return
	s.wg.Wait()
	if s.web != nil {
		// Cancels a running "Back up now" and waits for it, so the store is
		// never closed under a backup that is still writing.
		s.web.Close()
	}
	if s.notifier != nil {
		s.notifier.Close()
	}
	if s.suite != nil {
		s.suite.FlushAudit()
	}
	s.reloadMu.Lock()
	s.stopping = true
	s.syncTailers(nil)
	s.reloadMu.Unlock()
	s.twg.Wait()
	if s.eng != nil {
		ectx, ecancel := engineStopContext(ctx)
		err := s.eng.Stop(ectx)
		ecancel()
		if err != nil && !errors.Is(err, engine.ErrState) {
			errs = append(errs, fmt.Errorf("engine: %w", err))
		}
		st := s.eng.Status()
		if err != nil && !errors.Is(err, engine.ErrState) {
			s.log.Error("the engine could not flush its queue before the shutdown deadline; queued events were lost", "lost_events", st.LostEvents,
				"lost_findings", st.LostFindings, "events_committed", st.EventsCommitted)
		} else {
			s.log.Info("engine stopped", "events_committed", st.EventsCommitted, "lost_events", st.LostEvents,
				"lost_at_stop_full", st.LostAtStopFull, "lost_findings", st.LostFindings,
				"lost_findings_at_stop_full", st.LostFindingsAtStopFull)
		}
	}
	if s.st != nil {
		ct, err := s.st.CloseTimed()
		if err != nil && !errors.Is(err, store.ErrClosed) {
			errs = append(errs, fmt.Errorf("database: %w", err))
		}
		if !errors.Is(err, store.ErrClosed) {
			ms := func(d time.Duration) int64 { return d.Milliseconds() }
			s.log.Info("database closed", "total_ms", ms(ct.Total), "check_ms", ms(ct.Check),
				"checkpointer_ms", ms(ct.Checkpointer), "marker_ms", ms(ct.Marker), "optimize_ms", ms(ct.Optimize),
				"checkpoint_ms", ms(ct.Checkpoint), "connections_ms", ms(ct.Connections), "wal_bytes", ct.WALBytes,
				"marker_failed", ct.MarkerFailed, "checkpoint_incomplete", ct.CheckpointIncomplete)
		}
	}
	return errors.Join(errs...)
}

// engineStopContext is the engine's shutdown deadline: the caller's
// deadline, but never less than engineStopReserve from now, and never
// already cancelled because an earlier step used up the caller's time. The
// flush is bounded either way.
func engineStopContext(parent context.Context) (context.Context, context.CancelFunc) {
	d := time.Now().Add(engineStopReserve)
	if pd, ok := parent.Deadline(); ok && pd.After(d) {
		d = pd
	}
	return context.WithDeadline(context.WithoutCancel(parent), d)
}

// errClass names an error by its store sentinel for logs, never its text.
func errClass(err error) string {
	switch {
	case errors.Is(err, store.ErrFull):
		return "full"
	case errors.Is(err, store.ErrCorrupt):
		return "corrupt"
	case errors.Is(err, store.ErrNewerFormat):
		return "newer_format"
	case errors.Is(err, store.ErrUncertain):
		return "uncertain"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "other"
}

// runServe is "aegis serve": start, wait for ctx (SIGINT/SIGTERM) or a
// failed component, then shut down with a deadline.
func runServe(ctx context.Context, environ []string, stderr io.Writer) error {
	cfg, err := loadConfig(envFrom(environ))
	if err != nil {
		return err
	}
	log := newLogger(stderr, cfg.LogLevel)
	s, err := startServer(ctx, cfg, log)
	if err != nil {
		return err
	}
	var runErr error
	select {
	case <-ctx.Done():
		log.Info("signal received; shutting down")
	case runErr = <-s.failed:
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := s.shutdown(sctx); err != nil {
		log.Error("shutdown incomplete", "class", errClass(err))
		runErr = errors.Join(runErr, err)
	}
	log.Info("stopped")
	return runErr
}
