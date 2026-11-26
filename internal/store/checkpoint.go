package store

import (
	"context"
	"database/sql"
	"strconv"
	"time"
)

// Background WAL checkpointing (v12, Linux gate r9 G4).
//
// The writer connection does not checkpoint inside its commits
// (wal_autocheckpoint=0, verified like every PRAGMA). SQLite's automatic
// checkpoint ran inside the commit that pushed the WAL past 1000 pages,
// under the store's writer lock: it copied every page of the WAL into the
// database file and synced it before the next write could start. Size
// retention's delete batches touch pages all over the random-order indexes
// (account names, addresses, event identities), so nearly every one of
// their commits paid for a checkpoint, and so did the ingest commits
// between them: under concurrent ingest a cold store's first run deleted
// about 4.1k events/s against 37-48k/s without ingest.
//
// A dedicated connection now runs PRAGMA wal_checkpoint(PASSIVE) whenever
// the WAL file holds at least ckptMinBytes, woken after commits and every
// ckptEvery. A PASSIVE checkpoint never waits for and never blocks the
// writer or readers: commits keep appending to the WAL while it copies.
// SQLite starts the WAL over from the beginning only at the start of a
// write that finds everything in it copied (and no reader still using
// it); under steady ingest each pass ends with newer commits behind it,
// so when the WAL holds more than walResetFrames the checkpointer copies
// the small rest once more while holding the writer lock, and the next
// commit starts the WAL over (the file is cut back to journal_size_limit).
// The bulk of the copying, and its sync of the database, stay outside the
// lock. Durability is unchanged: a commit still syncs the WAL
// (synchronous=FULL) before it returns, and a checkpoint syncs the
// database before the WAL is reused.
//
// The checkpointer's connection is not query_only (a checkpoint writes the
// database file) and runs nothing but the checkpoint statement. It stops
// before Close checkpoints for the last time.

const (
	// ckptMinBytes is the WAL size at which the checkpointer copies it
	// into the database: SQLite's own autocheckpoint threshold (1000
	// pages of 4 KiB).
	ckptMinBytes = 1000 * 4096
	// ckptEvery is how often the checkpointer looks at the WAL when no
	// commit woke it.
	ckptEvery = time.Second
)

// checkpointHook, set only by tests, runs before each background
// checkpoint.
var checkpointHook func()

// startCheckpointer opens the checkpointer's connection and starts its
// loop. Called once by open, after the writer is configured.
func (s *SQLite) startCheckpointer(ctx context.Context) error {
	db := sql.OpenDB(newConnector(s.path, roleCkpt))
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return classify(err, "open checkpointer")
	}
	cctx, cancel := context.WithCancel(context.Background())
	s.ckpt, s.ckptCancel = db, cancel
	s.ckptKick = make(chan struct{}, 1)
	s.ckptDone = make(chan struct{})
	go func() {
		defer close(s.ckptDone)
		s.checkpointLoop(cctx)
	}()
	return nil
}

func (s *SQLite) checkpointLoop(ctx context.Context) {
	t := time.NewTicker(ckptEvery)
	defer t.Stop()
	var lockedAt int64 // the WAL's length at the last locked pass
	var idle ckptIdle
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.ckptKick:
		}
		if s.corrupt.Load() {
			continue
		}
		s.truncateIdle(ctx, &idle)
		if s.walBytes() < ckptMinBytes {
			continue
		}
		if checkpointHook != nil {
			checkpointHook()
		}
		frames, _, ok := s.checkpointOnce(ctx)
		// A short WAL, one that did not grow since the last locked pass
		// (idle: it starts over at the next commit), or a long snapshot
		// of this process (integrity check, backup) that no checkpoint
		// can pass: no locked pass.
		if !ok || frames < walResetFrames || frames == lockedAt || s.snapHolders.Load() > 0 {
			continue
		}
		lockedAt = frames
		// The WAL keeps growing: commits arrived during every pass, so
		// it was never found fully copied at the start of a write, and
		// SQLite only starts it over then. Copy the little that is left
		// while holding the writer lock (no commit can append meanwhile);
		// the next commit starts the WAL from the beginning.
		s.wmu.Lock()
		if !s.closed.Load() && ctx.Err() == nil {
			s.checkpointOnce(ctx)
			s.ckptLocked.Add(1)
		}
		s.wmu.Unlock()
	}
}

// walResetFrames is the WAL length (frames) beyond which the checkpointer
// finishes a pass under the writer lock so the WAL can start over: four
// times ckptMinBytes of 4 KiB pages.
const walResetFrames = 4 * ckptMinBytes / 4096

// checkpointOnce runs one PASSIVE checkpoint on the checkpointer's
// connection and returns the WAL's length in frames and how many of them
// are copied into the database.
func (s *SQLite) checkpointOnce(ctx context.Context) (frames, copied int64, ok bool) {
	var busy int64
	if err := s.ckpt.QueryRowContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &frames, &copied); err != nil {
		return 0, 0, false
	}
	s.ckptRuns.Add(1)
	return frames, copied, true
}

// Idle truncation (v14). After a restart SQLite reuses the WAL file from
// its beginning and cuts it back only to journal_size_limit (64 MiB), so
// after a burst of ingest the file kept its size (gate r10: about 34 MB)
// through idle minutes until stop. Once no connection has committed for
// ckptIdleAfter (PRAGMA data_version on the checkpointer's connection
// changes with every commit of another connection: this process's writer
// or any other) and no long snapshot of this process is held, the
// checkpointer runs one PRAGMA wal_checkpoint(TRUNCATE): it copies what is
// left, waits for the WAL to be unused and truncates the file to zero
// bytes. It runs under the writer lock (no commit of this process can
// start meanwhile) with a busy wait of at most ckptTruncateWait for other
// readers and writers, so a writer waits at most about that long; if the
// WAL is still in use (a reader's snapshot), it tries again after
// ckptIdleRetry. It runs once per idle period: the next commit starts a
// new one. These are internal bounds, not settings.
const (
	// ckptTruncateWait bounds the TRUNCATE checkpoint's busy wait.
	ckptTruncateWait = 100 * time.Millisecond
	// ckptIdleRetry is how long a TRUNCATE that found the WAL in use
	// waits before the next attempt.
	ckptIdleRetry = 10 * time.Second
)

// ckptIdleAfter is how long the store must see no commit before the
// checkpointer truncates the WAL. A variable only so tests can shorten it.
var ckptIdleAfter = 60 * time.Second

// ckptNow is the checkpointer's clock (monotonic); replaced only by tests,
// before Open, to step it.
var ckptNow = time.Now

// ckptIdle is the checkpointer's view of the store's idleness.
type ckptIdle struct {
	ver     int64     // the last data_version read
	seen    bool      // ver is set
	since   time.Time // when ver was first seen (the last commit, within a tick)
	done    bool      // the WAL was truncated since ver changed
	retryAt time.Time // after a busy attempt, the next one waits until then
	// recent holds the times of the last ckptQuietMax+1 data_version
	// changes seen (oldest first), for the quiet rule.
	recent []time.Time
}

// Quiet truncation (v15, gate r11). A server whose status is polled with an
// API token records the token's last use once a minute, so the store never
// went ckptIdleAfter without a commit and the WAL (61.6 MB after the soak)
// was never truncated. A store is quiet when at most ckptQuietMax commits
// (checkpointer ticks that saw a data_version change) fell within the last
// ckptIdleAfter and none within ckptQuietGap: then a WAL of at least
// ckptQuietMinBytes is truncated the same way as an idle one. Steady ingest
// changes data_version nearly every tick, so it is never quiet; a WAL under
// ckptQuietMinBytes waits for full idleness.
const (
	ckptQuietMax      = 6
	ckptQuietGap      = 5 * time.Second
	ckptQuietMinBytes = 1 << 20
)

// quiet reports whether the quiet rule allows a truncation at now.
func (st *ckptIdle) quiet(now time.Time) bool {
	if len(st.recent) == 0 || now.Sub(st.recent[len(st.recent)-1]) < ckptQuietGap {
		return false
	}
	// ckptQuietMax+1 changes all inside the window: busy.
	return len(st.recent) <= ckptQuietMax || now.Sub(st.recent[0]) >= ckptIdleAfter
}

// truncateIdle runs the idle TRUNCATE checkpoint when it is due.
func (s *SQLite) truncateIdle(ctx context.Context, st *ckptIdle) {
	now := ckptNow()
	ver, ok := s.ckptDataVersion(ctx)
	if !ok {
		return
	}
	if !st.seen || ver != st.ver {
		recent := st.recent
		if st.seen {
			recent = append(recent, now)
			if len(recent) > ckptQuietMax+1 {
				recent = append(recent[:0], recent[len(recent)-ckptQuietMax-1:]...)
			}
		}
		*st = ckptIdle{ver: ver, seen: true, since: now, recent: recent}
		return
	}
	if st.done || now.Before(st.retryAt) {
		return
	}
	wal := s.walBytes()
	if wal == 0 {
		st.done = true
		return
	}
	if now.Sub(st.since) < ckptIdleAfter && (wal < ckptQuietMinBytes || !st.quiet(now)) {
		return
	}
	if s.snapHolders.Load() > 0 {
		return // a backup or integrity check holds a snapshot: later
	}
	s.wmu.Lock()
	if s.closed.Load() || ctx.Err() != nil {
		s.wmu.Unlock()
		return
	}
	if v, ok := s.ckptDataVersion(ctx); !ok || v != st.ver {
		s.wmu.Unlock()
		return // a commit landed: the next tick starts a new idle period
	}
	if ckptTruncateHook != nil {
		ckptTruncateHook()
	}
	busy, ok := s.truncateOnce(ctx)
	if ok && !busy {
		// Counted before the lock is released (RC-STORE-4): whoever sees
		// the emptied WAL file also sees the count.
		s.ckptTruncated.Add(1)
	}
	if ckptAfterTruncateHook != nil {
		ckptAfterTruncateHook()
	}
	s.wmu.Unlock()
	if ok && !busy {
		st.done = true
		return
	}
	st.retryAt = now.Add(ckptIdleRetry)
}

// ckptTruncateHook, set only by tests, runs under the writer lock just
// before the idle TRUNCATE checkpoint.
var ckptTruncateHook func()

// ckptAfterTruncateHook, set only by tests, runs under the writer lock just
// after the idle TRUNCATE checkpoint and its count.
var ckptAfterTruncateHook func()

// ckptDataVersion reads PRAGMA data_version on the checkpointer's
// connection.
func (s *SQLite) ckptDataVersion(ctx context.Context) (int64, bool) {
	var v int64
	if err := s.ckpt.QueryRowContext(ctx, `PRAGMA data_version`).Scan(&v); err != nil {
		return 0, false
	}
	return v, true
}

// truncateOnce runs PRAGMA wal_checkpoint(TRUNCATE) on the checkpointer's
// connection with a busy wait of at most ckptTruncateWait, and reports
// whether the WAL was still in use (busy).
func (s *SQLite) truncateOnce(ctx context.Context) (busy, ok bool) {
	c, err := s.ckpt.Conn(ctx)
	if err != nil {
		return false, false
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `PRAGMA busy_timeout=`+strconv.Itoa(int(ckptTruncateWait/time.Millisecond))); err != nil {
		return false, false
	}
	// The connection's usual busy wait comes back whatever happens (it
	// runs only checkpoints, and PASSIVE never waits).
	defer func() {
		if _, err := c.ExecContext(context.WithoutCancel(ctx), `PRAGMA busy_timeout=`+strconv.Itoa(busyTimeoutMS)); err != nil {
			discardConn(c)
		}
	}()
	var b, frames, copied int64
	if err := c.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&b, &frames, &copied); err != nil {
		return false, false
	}
	s.ckptRuns.Add(1)
	return b != 0, true
}

// kickCheckpointer wakes the checkpointer after a commit (non-blocking).
func (s *SQLite) kickCheckpointer() {
	if s.ckptKick == nil {
		return
	}
	select {
	case s.ckptKick <- struct{}{}:
	default:
	}
}

// stopCheckpointer stops the loop and closes its connection; idempotent.
func (s *SQLite) stopCheckpointer() error {
	if s.ckptCancel == nil {
		return nil
	}
	s.ckptCancel()
	<-s.ckptDone
	s.ckptCancel = nil
	err := s.ckpt.Close()
	s.ckpt = nil
	return err
}
