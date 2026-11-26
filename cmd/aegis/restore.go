package main

// "aegis restore <backup> <empty-datadir>": copy a checked backup pair (the
// database and, when the backup has one, its sealed settings copy
// <backup>.vault.json) into a new, empty data directory. It never
// overwrites anything: the target must be missing (it is created 0700 when
// its parent is writable) or an empty directory that this user owns with no
// group or other permission bits, such as one an administrator made with
// "install -d -o security-goblin -g security-goblin -m 0700 <dir>".
//
// Order, so that a server started at the same time can never share the
// directory with a half-done restore:
//
//  1. The backup is refused when it has a non-empty <backup>-wal or a
//     <backup>-journal beside it (committed changes that are not in the
//     file itself); nothing is created before that.
//  2. The target is checked (or created) and the store's directory lock
//     file is created exclusively in it and locked. A server that starts
//     now finds the lock held and refuses to open.
//  3. With the lock held: the target must still hold nothing but that lock
//     file, the backup is checked, store.Restore copies it into a private
//     staging directory inside the target (so a read-only parent is fine),
//     the copy is checked again (new lineage, restored_from), and it gets
//     its final name with a hard link that never replaces an existing file.
//     The sealed settings copy follows.
//  4. On any failure, only files this run created are removed, each matched
//     by its device and inode number; the lock file only while this run
//     holds its lock. Anything else in the directory is left alone, and a
//     directory restore did not create is never removed.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/store"
	"github.com/UnixDaemon12/security-goblin/internal/vault"
	"github.com/UnixDaemon12/security-goblin/internal/web"
)

func init() { subcommands["restore"] = cmdRestore }

// restoreLockName is the store's directory lock file (store.lockFileName).
// TestRestoreCommand checks the name still matches: store.Open must find
// the lock this command holds.
const restoreLockName = "security-goblin.lock"

// restoreTimeout bounds the checks, the copy and the second check.
const restoreTimeout = time.Hour

// restorePairingLine tells what happens to suite pairings after a restore
// (RC-SUITE-1): the new lineage makes the first start hold every pairing.
const restorePairingLine = "suite pairings: every pairing in the backup is held at the first start (or aegis pair command) until you act. " +
	"On Settings > Pairing, revoke any that were revoked or disconnected after the backup; confirm each of the others with " +
	"Resume on that page, or with aegis pair resume <pair-id> while the server is stopped, or pair it again"

// restoreStagePrefix names the private staging directory inside the target.
const restoreStagePrefix = ".restore-staging-"

// restoreHook, when set (tests only), runs at fixed points of a restore:
// "prepared" after the target is checked and before the lock is taken,
// "locked" right after the directory lock is taken, "copied" after the
// checked copy is in the staging directory and before it gets its name.
var restoreHook func(phase, target string)

func cmdRestore(ctx context.Context, args []string, cio cliIO) error {
	if len(args) != 2 || args[0] == "" || args[1] == "" ||
		strings.IndexByte(args[0], 0) >= 0 || strings.IndexByte(args[1], 0) >= 0 {
		return errSubUsage
	}
	backup, err := filepath.Abs(args[0])
	if err != nil {
		return errSubUsage
	}
	target, err := filepath.Abs(args[1])
	if err != nil {
		return errSubUsage
	}
	// A master key that is set but unusable stops the restore before
	// anything is created; "not set" restores without the unseal check.
	key, err := optionalKey(envFrom(cio.environ), target)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, restoreTimeout)
	defer cancel()

	// 1. Nothing is created for a backup with uncheckpointed changes.
	if err := refuseHotBackup(backup); err != nil {
		return err
	}
	// 2. The target, then the lock.
	createdDir, err := prepareRestoreDir(target)
	if err != nil {
		return err
	}
	r := &restoreRun{target: target, createdDir: createdDir}
	ok := false
	defer func() { r.finish(ok) }()
	if restoreHook != nil {
		restoreHook("prepared", target)
	}
	if err := r.lock(); err != nil {
		return err
	}
	if restoreHook != nil {
		restoreHook("locked", target)
	}
	// 3. Everything else under the lock.
	if err := r.onlyLockInTarget(); err != nil {
		return err
	}
	info, err := store.Files{}.RestoreCheck(ctx, backup)
	if err != nil {
		return fmt.Errorf("the backup failed its checks: %w", err)
	}
	// The settings copy is read once, here: exactly these bytes are
	// restored below, so a copy removed (a UI backup pruning) or replaced
	// after this check cannot silently drop or change the settings.
	vaultRaw, vaultPresent, err := readVaultFile(backup + web.BackupVaultSuffix)
	if err != nil || (vaultPresent && vault.CheckFormat(vaultRaw) != nil) {
		return errors.New("the sealed settings copy beside the backup failed its checks")
	}
	stage, err := r.makeStage()
	if err != nil {
		return err
	}
	lin, err := store.Files{}.Restore(ctx, backup, stage)
	if err != nil {
		return fmt.Errorf("restore failed: %w", err)
	}
	// A -wal that appeared while the file was copied would mean the copy
	// may lack its newest changes.
	if err := refuseHotBackup(backup); err != nil {
		return err
	}
	// Check the copy itself: the backup file could have changed between the
	// first check and the copy.
	staged := filepath.Join(stage, store.DBFileName)
	got, err := store.Files{}.RestoreCheck(ctx, staged)
	if err != nil {
		return fmt.Errorf("the restored copy failed its checks: %w", err)
	}
	if got.Lineage != lin || got.RestoredFrom != info.Lineage || lin == info.Lineage {
		return errors.New("the restored copy does not carry the expected new lineage")
	}
	if restoreHook != nil {
		restoreHook("copied", target)
	}
	db := filepath.Join(target, store.DBFileName)
	if err := r.publish(staged, db); err != nil {
		return err
	}
	// The sealed settings: copied and checked like a backup; unsealed when
	// the master key is set in this environment.
	how, err := restoreVault(vaultRaw, vaultPresent, target, key)
	if err != nil {
		return fmt.Errorf("restoring the sealed settings failed: %w", err)
	}
	if how != vaultNone {
		if err := r.record(vault.Path(target)); err != nil {
			_ = os.Remove(vault.Path(target)) // writeNew created it exclusively just now
			return err
		}
	}
	if err := r.removeStage(); err != nil {
		return err
	}
	if err := syncDirOf(db); err != nil {
		return fmt.Errorf("cannot sync %s: %w", target, err)
	}
	ok = true
	if err := printInfo(cio.out, db, got); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(cio.out, vaultLine(vault.Path(target), how)); err != nil {
		return err
	}
	if how == vaultNone {
		fmt.Fprintln(cio.errOut, "warning: the backup has no sealed settings copy; enter the webhook URL, signing secret and pairings again after starting")
	} else if _, err := fmt.Fprintln(cio.out, restorePairingLine); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cio.out, "restored into %s with a new lineage; put the matching master key in place before starting the server\n", target)
	return err
}

// refuseHotBackup refuses a backup file that has committed changes outside
// it: a non-empty <backup>-wal, or any <backup>-journal (a rollback journal
// means a transaction was cut off). The checks open the backup read-only
// and immutable, so they would not see those changes; the copy would
// silently lose them. It never opens or changes the backup.
func refuseHotBackup(backup string) error {
	advice := "open it once with sqlite3 (sqlite3 " + backup + " 'PRAGMA wal_checkpoint(TRUNCATE);'), or better, make a new backup with 'aegis backup', which always writes a consistent copy"
	fi, err := os.Lstat(backup + "-wal")
	switch {
	case err == nil && (!fi.Mode().IsRegular() || fi.Size() > 0):
		return fmt.Errorf("the backup has a write-ahead log beside it (%s-wal) holding changes that are not in the file itself, so restoring it would lose them: %s", backup, advice)
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("cannot check for %s-wal beside the backup", backup)
	}
	if _, err := os.Lstat(backup + "-journal"); err == nil {
		return fmt.Errorf("the backup has a rollback journal beside it (%s-journal): a write was cut off, so the file may not be consistent: %s", backup, advice)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("cannot check for %s-journal beside the backup", backup)
	}
	return nil
}

// prepareRestoreDir makes sure target is an empty private directory owned
// by this user, creating it (0700) when it is missing. It reports whether
// it created the directory.
func prepareRestoreDir(target string) (created bool, err error) {
	fi, err := os.Lstat(target)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Mkdir(target, 0o700); err != nil {
			return false, mkdirError(target, err)
		}
		// Mkdir applies the umask; make the mode exact.
		if err := os.Chmod(target, 0o700); err != nil {
			_ = os.Remove(target)
			return false, fmt.Errorf("cannot set the mode of %s", target)
		}
		fi, err = os.Lstat(target)
		if err != nil {
			_ = os.Remove(target)
			return false, fmt.Errorf("cannot read %s", target)
		}
		created = true
	case err != nil:
		return false, fmt.Errorf("cannot read %s", target)
	}
	undo := func() {
		if created {
			_ = os.Remove(target)
		}
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		undo()
		return false, fmt.Errorf("%s is not a plain directory", target)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		undo()
		return false, fmt.Errorf("%s must be private (mode 0700): it gives group or other users access", target)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() || int(st.Uid) != os.Getuid() {
		undo()
		return false, fmt.Errorf("%s is not owned by the user running the restore (run the restore as the user that runs the server, for example with sudo -u security-goblin)", target)
	}
	empty, err := dirEmpty(target)
	if err != nil {
		undo()
		return false, fmt.Errorf("cannot list %s", target)
	}
	if !empty {
		return false, fmt.Errorf("%s is not empty; restore only writes into an empty directory and never overwrites anything", target)
	}
	return created, nil
}

// mkdirError explains why a missing target could not be created.
func mkdirError(target string, err error) error {
	parent := filepath.Dir(target)
	switch {
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("cannot create %s: permission denied. Its parent directory %s exists but this user cannot write to it. Create the target first as root, owned by the user that runs the restore and the server, then run the restore again, for example: install -d -o security-goblin -g security-goblin -m 0700 %s", target, parent, target)
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("cannot create %s: its parent directory %s does not exist (restore never creates parent directories)", target, parent)
	}
	return fmt.Errorf("cannot create %s (its parent directory must exist and be writable)", target)
}

// dirEmpty reports whether dir has no entries at all (hidden ones count).
func dirEmpty(dir string) (bool, error) {
	f, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	defer f.Close()
	names, err := f.Readdirnames(1)
	if errors.Is(err, io.EOF) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return len(names) == 0, nil
}

// fileID identifies a file this run created: its path and the device and
// inode it had then. A file at that path with another identity belongs to
// someone else and is never removed.
type fileID struct {
	path     string
	dev, ino uint64
}

func idOf(path string) (fileID, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return fileID{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, errors.New("no file identity")
	}
	return fileID{path: path, dev: uint64(st.Dev), ino: uint64(st.Ino)}, nil
}

// same reports whether path is still the regular file id recorded.
func (id fileID) same() bool {
	fi, err := os.Lstat(id.path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && uint64(st.Dev) == id.dev && uint64(st.Ino) == id.ino
}

// restoreRun tracks what one restore created, so a failure removes exactly
// that and nothing else.
type restoreRun struct {
	target     string
	createdDir bool
	lockFile   *os.File // held exclusive lock; nil when not held
	lockID     fileID
	stage      string // staging directory this run created, "" when none
	stageID    fileID // its identity (directories are matched too)
	created    []fileID
}

// lock creates the store's lock file in the target exclusively and takes
// its lock. A lock file that already exists means another process got
// there first: the target is no longer empty, and restore stops without
// touching it.
func (r *restoreRun) lock() error {
	p := filepath.Join(r.target, restoreLockName)
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s is no longer empty: another process (a starting server?) created %s; stop it and use an empty directory", r.target, restoreLockName)
		}
		return fmt.Errorf("cannot create the lock file in %s", r.target)
	}
	id, err := idOf(p)
	if err != nil {
		f.Close()
		return fmt.Errorf("cannot read the lock file in %s", r.target)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		// Another process opened the new file and locked it first: it is
		// theirs now, and it stays.
		f.Close()
		return fmt.Errorf("%s is in use by another process (a starting server?); stop it and use an empty directory", r.target)
	}
	if err := f.Chmod(0o600); err != nil {
		r.lockFile, r.lockID = f, id
		return fmt.Errorf("cannot set the mode of the lock file in %s", r.target)
	}
	r.lockFile, r.lockID = f, id
	return nil
}

// onlyLockInTarget checks that, with the lock held, the target holds
// nothing but this run's lock file.
func (r *restoreRun) onlyLockInTarget() error {
	d, err := os.Open(r.target)
	if err != nil {
		return fmt.Errorf("cannot list %s", r.target)
	}
	names, err := d.Readdirnames(3)
	d.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("cannot list %s", r.target)
	}
	if len(names) != 1 || names[0] != restoreLockName || !r.lockID.same() {
		return fmt.Errorf("%s is no longer empty: something else wrote into it while the restore started; restore only writes into an empty directory", r.target)
	}
	return nil
}

// makeStage creates the private staging directory inside the target.
func (r *restoreRun) makeStage() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errors.New("cannot name the staging directory")
	}
	p := filepath.Join(r.target, restoreStagePrefix+hex.EncodeToString(b[:]))
	if err := os.Mkdir(p, 0o700); err != nil {
		return "", fmt.Errorf("cannot create a staging directory in %s", r.target)
	}
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() {
		_ = os.Remove(p)
		return "", fmt.Errorf("cannot read the staging directory in %s", r.target)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		_ = os.Remove(p)
		return "", fmt.Errorf("cannot read the staging directory in %s", r.target)
	}
	r.stage, r.stageID = p, fileID{path: p, dev: uint64(st.Dev), ino: uint64(st.Ino)}
	if err := os.Chmod(p, 0o700); err != nil {
		return "", fmt.Errorf("cannot set the mode of the staging directory in %s", r.target)
	}
	return p, nil
}

// stageIsOurs reports whether the staging path is still the directory this
// run created.
func (r *restoreRun) stageIsOurs() bool {
	if r.stage == "" {
		return false
	}
	fi, err := os.Lstat(r.stage)
	if err != nil || fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && uint64(st.Dev) == r.stageID.dev && uint64(st.Ino) == r.stageID.ino
}

// publish gives the staged database its final name without ever replacing
// an existing file, and records it as created by this run.
func (r *restoreRun) publish(staged, db string) error {
	id, err := idOf(staged)
	if err != nil {
		return errors.New("the staged copy disappeared")
	}
	if err := linkNoClobber(staged, db); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s appeared in the target during the restore; it was left alone", store.DBFileName)
		}
		return err
	}
	id.path = db
	if !id.same() {
		return errors.New("the restored database is not the checked copy")
	}
	r.created = append(r.created, id)
	return nil
}

// record notes a file this run just created exclusively.
func (r *restoreRun) record(path string) error {
	id, err := idOf(path)
	if err != nil {
		return fmt.Errorf("cannot read %s", path)
	}
	r.created = append(r.created, id)
	return nil
}

// stageNames are the only names a staging directory may hold: the store's
// copy and its side files, and the store's lock. store.Restore removes its
// own temporary file on failure.
var stageNames = []string{store.DBFileName, store.DBFileName + "-wal", store.DBFileName + "-shm", store.DBFileName + "-journal", restoreLockName}

// removeStage removes the staging directory and what store.Restore left in
// it (only the names in stageNames). It is an error if the directory is
// then not empty.
func (r *restoreRun) removeStage() error {
	if !r.stageIsOurs() {
		if r.stage == "" {
			return nil
		}
		return errors.New("the staging directory was replaced during the restore; it was left alone")
	}
	for _, n := range stageNames {
		p := filepath.Join(r.stage, n)
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			_ = os.Remove(p)
		}
	}
	if err := os.Remove(r.stage); err != nil {
		return fmt.Errorf("cannot remove the staging directory %s", r.stage)
	}
	r.stage = ""
	return nil
}

// finish ends the run. On failure it removes what this run created, in
// reverse order, each only when its identity still matches; the lock file
// only while its lock is still held; and the target only when this run
// created it and it is empty again. Then it releases the lock. On success
// the lock file stays (store.Open reuses it) and the lock is released.
func (r *restoreRun) finish(ok bool) {
	if !ok {
		for i := len(r.created) - 1; i >= 0; i-- {
			if r.created[i].same() {
				_ = os.Remove(r.created[i].path)
			}
		}
		_ = r.removeStage()
		if r.lockFile != nil && r.lockID.same() {
			_ = os.Remove(r.lockID.path)
		}
	}
	if r.lockFile != nil {
		_ = r.lockFile.Close() // releases the lock
		r.lockFile = nil
	}
	if !ok && r.createdDir {
		_ = os.Remove(r.target) // fails, harmlessly, unless empty
	}
}
