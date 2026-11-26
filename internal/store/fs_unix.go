//go:build linux || darwin || freebsd || openbsd || netbsd

package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// ErrUnsafePath is returned (wrapped in ErrInvalid) when the data directory or
// a database file fails the ownership, mode or symlink policy.
var ErrUnsafePath = fmt.Errorf("%w: unsafe database path", ErrInvalid)

// checkDir enforces the data directory policy: the final path element exists,
// is a real directory (not a symlink), is owned by the current user and is
// not writable by group or others. Parent directories are not checked; the
// operator owns the path leading to the data directory.
func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("%w: data directory not accessible", ErrUnsafePath)
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%w: data directory is not a plain directory", ErrUnsafePath)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: data directory is group or world writable", ErrUnsafePath)
	}
	if !ownedByMe(fi) {
		return fmt.Errorf("%w: data directory not owned by this user", ErrUnsafePath)
	}
	return nil
}

// checkFile enforces the policy for the database and its -wal/-shm side
// files. A missing file is fine when mustExist is false. Existing files must
// be regular, not symlinks, owned by the current user and have no group or
// other permission bits.
func checkFile(path string, mustExist bool) (exists bool, err error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		if mustExist {
			return false, fmt.Errorf("%w: database file missing", ErrUnsafePath)
		}
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: database file not accessible", ErrUnsafePath)
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return true, fmt.Errorf("%w: database file is not a regular file", ErrUnsafePath)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return true, fmt.Errorf("%w: database file permissions too open", ErrUnsafePath)
	}
	if !ownedByMe(fi) {
		return true, fmt.Errorf("%w: database file not owned by this user", ErrUnsafePath)
	}
	return true, nil
}

func ownedByMe(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// createPrivate creates path exclusively with mode 0600 without following
// symlinks, syncs it and closes it.
func createPrivate(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("%w: cannot create database file", ErrUnsafePath)
	}
	if err := f.Chmod(0o600); err != nil { // umask may not widen, but be explicit
		f.Close()
		return fmt.Errorf("store: set database file mode: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("store: sync new file: %w", err)
	}
	return f.Close()
}

// lockDir takes an exclusive, non-blocking advisory lock on the lock file so
// that only one process opens the database for writing. The lock is released
// when the returned file is closed (or the process exits).
func lockDir(path string) (*os.File, error) {
	if _, err := checkFile(path, false); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open lock file", ErrUnsafePath)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: database is in use by another process", ErrConflict)
	}
	return f, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

const oNoFollow = syscall.O_NOFOLLOW
